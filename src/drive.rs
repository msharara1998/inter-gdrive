//! Google Drive v3 REST client: adaptive rate limit, retries, typed errors.
use crate::{auth::TokenProvider, progress::Progress, types::*};
use bytes::Bytes;
use rand::Rng;
use reqwest::{
    header::{HeaderMap, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, LOCATION, RANGE, RETRY_AFTER},
    redirect::Policy,
    Client, Method, RequestBuilder, Response, StatusCode,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;
use tracing::debug;
use url::Url;

const FILE_FIELDS: &str =
    "id,name,mimeType,size,md5Checksum,modifiedTime,parents,appProperties,capabilities(canCopy,canDownload),trashed";
const PERMISSION_FIELDS: &str = "id,role,type,emailAddress";
const ALL_DRIVES: (&str, &str) = ("supportsAllDrives", "true");
const SLOW_CALL: Duration = Duration::from_secs(300);
const MAX_BACKOFF: Duration = Duration::from_secs(32);
const MAX_RETRY_AFTER: u64 = 60;
/// How far the local clock may run ahead of Google's when we look for a file we just made.
const CLOCK_SLACK: chrono::TimeDelta = chrono::TimeDelta::minutes(2);

#[derive(Debug, thiserror::Error)]
pub enum DriveError {
    #[error("not found: {0}")]
    NotFound(String),
    /// HTTP 409. With a pre-generated ID this means an earlier try worked.
    #[error("already exists: {0}")]
    Conflict(String),
    /// Still rate limited after all retries (this includes the 750 GB/day cap).
    #[error("rate limited by Google: {0}")]
    RateLimited(String),
    #[error("destination storage is full: {0}")]
    StorageFull(String),
    #[error("not allowed ({reason}): {message}")]
    Forbidden { reason: String, message: String },
    #[error("login problem: {0}")]
    Auth(String),
    #[error("HTTP {status}: {message}")]
    Http { status: u16, message: String },
    #[error("network: {0}")]
    Network(String),
}
pub type DResult<T> = Result<T, DriveError>;

#[derive(Debug, Clone)]
pub struct ClientOptions {
    /// e.g. https://www.googleapis.com/drive/v3 (no trailing slash)
    pub api_base: String,
    /// e.g. https://www.googleapis.com/upload/drive/v3
    pub upload_base: String,
    /// Ceiling, requests per second, for writes. Reads have a separate limiter with the same ceiling.
    pub tps: f64,
    /// Retries after the first try.
    pub retries: u32,
    /// First backoff wait in ms. Doubles each try with jitter, max 32 s.
    pub backoff_ms: u64,
}
impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            api_base: "https://www.googleapis.com/drive/v3".into(),
            upload_base: "https://www.googleapis.com/upload/drive/v3".into(),
            tps: 50.0,
            retries: 8,
            backoff_ms: 500,
        }
    }
}

#[allow(clippy::large_enum_variant)] // short-lived, never stored in bulk
pub enum UploadStatus {
    Done(DriveFile),
    Offset(u64),
    Expired,
}

/// Gives every request a time slot. Halves the rate when Google complains, then recovers slowly.
struct Limiter {
    max: f64,
    state: Mutex<Pace>,
}
struct Pace {
    rate: f64,
    next: Instant,
    last_cut: Option<Instant>,
}
impl Limiter {
    /// Requests that may start at once after an idle moment.
    const BURST: f64 = 4.0;

    fn new(max: f64) -> Self {
        let state = Pace { rate: max, next: Instant::now(), last_cut: None };
        Self { max, state: Mutex::new(state) }
    }
    async fn acquire(&self) {
        let slot = {
            let mut s = self.state.lock().unwrap();
            let gap = Duration::from_secs_f64(1.0 / s.rate);
            let now = Instant::now();
            let oldest = now.checked_sub(gap.mul_f64(Self::BURST - 1.0)).unwrap_or(now);
            let slot = s.next.max(oldest);
            s.next = slot + gap;
            slot
        };
        tokio::time::sleep_until(slot).await;
    }
    fn success(&self) {
        let mut s = self.state.lock().unwrap();
        s.rate = (s.rate + self.max / 1000.0).min(self.max);
    }
    /// Many parallel requests fail together, so only one cut per second counts.
    fn cut(&self) {
        let mut s = self.state.lock().unwrap();
        if s.last_cut.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
            s.last_cut = Some(Instant::now());
            s.rate = (s.rate / 2.0).max(self.max.min(1.0));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Fatal,
    RateLimit,
    Sharing,
    Unauthorized,
    /// The request never reached Google.
    Connect,
    /// Timeout, broken connection or server error: the request may have worked.
    Unclear,
}
#[derive(Debug)]
struct Fail {
    err: DriveError,
    kind: Kind,
    retry_after: Duration,
}
impl Fail {
    fn new(kind: Kind, err: DriveError) -> Self {
        Self { err, kind, retry_after: Duration::ZERO }
    }
}
impl From<reqwest::Error> for Fail {
    fn from(e: reqwest::Error) -> Self {
        let kind = match () {
            _ if e.is_builder() => Kind::Fatal,
            _ if e.is_connect() => Kind::Connect,
            _ => Kind::Unclear,
        };
        // An upload session URI is a secret, so the URL must not get into the message.
        let e = e.without_url();
        let mut text = e.to_string();
        let mut source = std::error::Error::source(&e);
        while let Some(s) = source {
            text = format!("{text}: {s}");
            source = s.source();
        }
        Fail::new(kind, DriveError::Network(text))
    }
}

fn classify(status: StatusCode, headers: &HeaderMap, body: &[u8]) -> Fail {
    let json: Value = serde_json::from_slice(body).unwrap_or_default();
    let error = &json["error"];
    let reason = error["errors"][0]["reason"].as_str().or(error["status"].as_str()).unwrap_or("").to_string();
    let message = match error["message"].as_str().or(error.as_str()) {
        Some(m) => m.to_string(),
        None => {
            let text = String::from_utf8_lossy(body);
            let text = text.trim();
            if text.is_empty() || text.starts_with(['<', '{']) {
                status.canonical_reason().unwrap_or("unknown error").to_string()
            } else {
                text.chars().take(200).collect()
            }
        }
    };
    let http = |message| DriveError::Http { status: status.as_u16(), message };
    let (kind, err) = match (status.as_u16(), reason.as_str()) {
        (403 | 429, "sharingRateLimitExceeded") => (Kind::Sharing, DriveError::RateLimited(message)),
        (403 | 429, "dailyLimitExceeded") => (Kind::Fatal, DriveError::RateLimited(message)),
        (403, "storageQuotaExceeded" | "teamDriveFileLimitExceeded" | "activeItemCreationLimitExceeded") => {
            (Kind::Fatal, DriveError::StorageFull(message))
        }
        (429, _) | (403, "userRateLimitExceeded" | "rateLimitExceeded") => {
            (Kind::RateLimit, DriveError::RateLimited(message))
        }
        (401, _) => (Kind::Unauthorized, DriveError::Auth(message)),
        (403, _) => (Kind::Fatal, DriveError::Forbidden { reason, message }),
        (404, _) => (Kind::Fatal, DriveError::NotFound(message)),
        (409, _) => (Kind::Fatal, DriveError::Conflict(message)),
        (408 | 500..=599, _) => (Kind::Unclear, http(message)),
        _ => (Kind::Fatal, http(message)),
    };
    let secs = headers.get(RETRY_AFTER).and_then(|v| v.to_str().ok()?.trim().parse::<u64>().ok());
    Fail { err, kind, retry_after: Duration::from_secs(secs.unwrap_or(0).min(MAX_RETRY_AFTER)) }
}

/// Retry state of one call.
#[derive(Default)]
struct Retry {
    tries: u32,
    sharing: u32,
    reauth: bool,
}
impl Retry {
    /// Waits before the next try, or returns the error when there must be none.
    async fn wait(&mut self, c: &Inner, fail: Fail) -> DResult<()> {
        let again = match fail.kind {
            Kind::Fatal => false,
            Kind::Unauthorized => !std::mem::replace(&mut self.reauth, true),
            Kind::Sharing => {
                self.sharing += 1;
                self.sharing <= 2 && self.tries < c.opts.retries
            }
            _ => self.tries < c.opts.retries,
        };
        if !again {
            return Err(fail.err);
        }
        c.progress.retry();
        if fail.kind == Kind::Unauthorized {
            debug!("access token rejected, trying again with a new one");
            return Ok(());
        }
        let full = Duration::from_millis(c.opts.backoff_ms.saturating_mul(1 << self.tries.min(20))).min(MAX_BACKOFF);
        let wait = full.mul_f64(rand::thread_rng().gen_range(0.5..=1.0)).max(fail.retry_after);
        self.tries += 1;
        debug!("retry {}/{} in {wait:.1?}: {}", self.tries, c.opts.retries, fail.err);
        tokio::time::sleep(wait).await;
        Ok(())
    }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}
impl Reply {
    fn json<T: DeserializeOwned>(&self) -> DResult<T> {
        serde_json::from_slice(&self.body)
            .map_err(|e| DriveError::Http { status: self.status.as_u16(), message: format!("unexpected reply: {e}") })
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct ListPage<T> {
    files: Vec<T>,
    next_page_token: Option<String>,
    incomplete_search: bool,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Created {
    created_time: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(flatten)]
    file: DriveFile,
}

/// Quote a value for a Drive search query.
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

struct Inner {
    auth: Arc<dyn TokenProvider>,
    opts: ClientOptions,
    progress: Arc<Progress>,
    api: Url,
    upload: Url,
    /// Metadata calls, HTTP/2.
    meta: Client,
    /// File data uses HTTP/1.1: one TCP connection per stream is faster than sharing one.
    down: Client,
    /// Separate from `down`, because reqwest's read timeout also runs while a request body is sent.
    up: Client,
    reads: Limiter,
    writes: Limiter,
}

/// One per account. Cheap to clone.
#[derive(Clone)]
pub struct DriveClient {
    inner: Arc<Inner>,
}

impl DriveClient {
    pub fn new(auth: Arc<dyn TokenProvider>, opts: ClientOptions, progress: Arc<Progress>) -> Self {
        let base = || {
            Client::builder()
                .user_agent(concat!("inter-gdrive/", env!("CARGO_PKG_VERSION")))
                .connect_timeout(Duration::from_secs(15))
                .tcp_nodelay(true)
                .tcp_keepalive(Duration::from_secs(30))
                .pool_idle_timeout(Duration::from_secs(90))
                .pool_max_idle_per_host(512)
                // Drive uses 308 for "upload not finished", which is not a redirect.
                .redirect(Policy::custom(|a| {
                    if a.status() == StatusCode::PERMANENT_REDIRECT {
                        a.stop()
                    } else {
                        Policy::default().redirect(a)
                    }
                }))
        };
        let data = || base().http1_only().no_gzip();
        let parse = |s: &str| Url::parse(s).expect("API base must be a valid URL");
        let inner = Inner {
            api: parse(&opts.api_base),
            upload: parse(&opts.upload_base),
            meta: base()
                .gzip(true)
                .timeout(Duration::from_secs(60))
                .http2_adaptive_window(true)
                .http2_keep_alive_interval(Duration::from_secs(20))
                .build()
                .expect("HTTP client"),
            down: data().read_timeout(Duration::from_secs(60)).build().expect("HTTP client"),
            up: data().build().expect("HTTP client"),
            reads: Limiter::new(opts.tps),
            writes: Limiter::new(opts.tps),
            auth,
            opts,
            progress,
        };
        Self { inner: Arc::new(inner) }
    }

    /// One try. Returns the response for 2xx and 308.
    async fn send(&self, write: bool, req: RequestBuilder) -> Result<Response, Fail> {
        let c = &*self.inner;
        let limiter = if write { &c.writes } else { &c.reads };
        limiter.acquire().await;
        let token = c.auth.token().await.map_err(|e| Fail::new(Kind::Fatal, DriveError::Auth(format!("{e:#}"))))?;
        let resp = req.bearer_auth(&token).send().await?;
        let status = resp.status();
        if status.is_success() || status == StatusCode::PERMANENT_REDIRECT {
            limiter.success();
            return Ok(resp);
        }
        let headers = resp.headers().clone();
        let fail = classify(status, &headers, &resp.bytes().await.unwrap_or_default());
        match fail.kind {
            Kind::RateLimit => {
                limiter.cut();
                c.progress.throttle();
            }
            // About sharing only: slowing down other requests would not help.
            Kind::Sharing => c.progress.throttle(),
            Kind::Unauthorized => c.auth.invalidate(&token).await,
            _ => {}
        }
        Err(fail)
    }

    /// One try, with the whole body read.
    async fn fetch(&self, write: bool, req: RequestBuilder) -> Result<Reply, Fail> {
        let resp = self.send(write, req).await?;
        Ok(Reply { status: resp.status(), headers: resp.headers().clone(), body: resp.bytes().await? })
    }

    /// With retries. Only for requests that are safe to repeat.
    async fn call(&self, write: bool, req: RequestBuilder) -> DResult<Reply> {
        let mut retry = Retry::default();
        loop {
            match self.fetch(write, again(&req)).await {
                Ok(r) => return Ok(r),
                Err(f) => retry.wait(&self.inner, f).await?,
            }
        }
    }

    /// With retries, for requests that make a new item. Never makes two.
    async fn create(&self, meta: &NewFile, req: RequestBuilder) -> DResult<DriveFile> {
        let since = chrono::Utc::now() - CLOCK_SLACK;
        let mut retry = Retry::default();
        let mut unclear = false;
        loop {
            let fail = match self.fetch(true, again(&req)).await {
                Ok(r) => return r.json(),
                Err(f) => f,
            };
            if let Some(id) = &meta.id {
                if matches!(fail.err, DriveError::Conflict(_)) {
                    return match self.get(id).await {
                        Ok(f) if !f.trashed => Ok(f),
                        Ok(_) | Err(DriveError::NotFound(_)) => Err(fail.err),
                        Err(e) => Err(e),
                    };
                }
                retry.wait(&self.inner, fail).await?;
                continue;
            }
            unclear |= fail.kind == Kind::Unclear;
            if !unclear {
                retry.wait(&self.inner, fail).await?;
                continue;
            }
            // An earlier try may have worked, so look for its result before the next one.
            let (Some(parent), true) = (meta.parents.first(), meta.app_properties.contains_key(PROP_SRC)) else {
                return Err(fail.err);
            };
            let waited = retry.wait(&self.inner, fail).await;
            if let Some(f) = self.find_created(parent, meta, since).await? {
                debug!("an earlier try had already made {}", f.id);
                return Ok(f);
            }
            waited?;
        }
    }

    async fn find_created(
        &self,
        parent: &str,
        meta: &NewFile,
        since: chrono::DateTime<chrono::Utc>,
    ) -> DResult<Option<DriveFile>> {
        let found: Vec<Created> = self.list(&named_query(parent, &meta.name), ",createdTime").await?;
        Ok(found
            .into_iter()
            .find(|c| {
                c.file.name == meta.name
                    && c.created_time.is_some_and(|t| t >= since)
                    && meta.app_properties.iter().all(|(k, v)| c.file.app_properties.get(k) == Some(v))
            })
            .map(|c| c.file))
    }

    async fn list<T: DeserializeOwned + Default>(&self, q: &str, extra_fields: &str) -> DResult<Vec<T>> {
        let fields = format!("nextPageToken,incompleteSearch,files({FILE_FIELDS}{extra_fields})");
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        let mut restarted = false;
        loop {
            let mut query = vec![
                ("q", q),
                ("pageSize", "1000"),
                ("fields", &fields),
                ("includeItemsFromAllDrives", "true"),
                ALL_DRIVES,
            ];
            query.extend(token.as_deref().map(|t| ("pageToken", t)));
            let page: ListPage<T> = match self.call(false, self.api(Method::GET, &["files"], &query)).await {
                Ok(r) => r.json()?,
                Err(DriveError::Http { status: 400 | 410, message }) if token.is_some() && !restarted => {
                    debug!("page token rejected, listing again from the start: {message}");
                    restarted = true;
                    token = None;
                    out.clear();
                    continue;
                }
                Err(e) => return Err(e),
            };
            if page.incomplete_search {
                // Going on could miss source files or copy files twice.
                return Err(DriveError::Http {
                    status: 200,
                    message: "Google returned an incomplete file list. Run the command again".into(),
                });
            }
            out.extend(page.files);
            token = page.next_page_token.filter(|t| !t.is_empty());
            if token.is_none() {
                return Ok(out);
            }
        }
    }

    fn api(&self, method: Method, path: &[&str], query: &[(&str, &str)]) -> RequestBuilder {
        self.inner.meta.request(method, url(&self.inner.api, path, query))
    }

    pub async fn about(&self) -> DResult<About> {
        let query = [("fields", "user(emailAddress),storageQuota(limit,usage)")];
        let v: Value = self.call(false, self.api(Method::GET, &["about"], &query)).await?.json()?;
        let num = |key: &str| v["storageQuota"][key].as_str().and_then(|s| s.parse().ok());
        Ok(About {
            email: v["user"]["emailAddress"].as_str().unwrap_or_default().into(),
            usage: num("usage").unwrap_or(0),
            limit: num("limit"),
        })
    }

    pub async fn get(&self, id: &str) -> DResult<DriveFile> {
        self.call(false, self.api(Method::GET, &["files", id], &[("fields", FILE_FIELDS), ALL_DRIVES])).await?.json()
    }

    /// All non-trashed children of the given parents (caller passes at most 50). Follows pages.
    pub async fn list_children(&self, parents: &[String]) -> DResult<Vec<DriveFile>> {
        let query = |ps: &[String]| {
            let any: Vec<_> = ps.iter().map(|p| format!("{} in parents", quote(p))).collect();
            format!("({}) and trashed=false", any.join(" or "))
        };
        if parents.is_empty() {
            return Ok(Vec::new());
        }
        let files = self.list(&query(parents), "").await?;
        if !files.is_empty() || parents.len() == 1 {
            return Ok(files);
        }
        // Google sometimes wrongly returns nothing when a query has several parents.
        let queries: Vec<_> = parents.chunks(1).map(query).collect();
        let lists = futures::future::try_join_all(queries.iter().map(|q| self.list(q, ""))).await?;
        Ok(lists.into_iter().flatten().collect())
    }

    pub async fn find_children_named(&self, parent: &str, name: &str) -> DResult<Vec<DriveFile>> {
        let mut files: Vec<DriveFile> = self.list(&named_query(parent, name), "").await?;
        files.retain(|f| f.name == name); // the search ignores upper and lower case
        Ok(files)
    }

    pub async fn generate_ids(&self, count: usize) -> DResult<Vec<String>> {
        #[derive(Deserialize)]
        struct Ids {
            ids: Vec<String>,
        }
        let mut out = Vec::with_capacity(count);
        while out.len() < count {
            let n = (count - out.len()).min(1000).to_string();
            let query = [("count", n.as_str()), ("space", "drive"), ("type", "files"), ("fields", "ids")];
            let reply = self.call(false, self.api(Method::GET, &["files", "generateIds"], &query)).await?;
            let ids = reply.json::<Ids>()?.ids;
            if ids.is_empty() {
                return Err(DriveError::Http { status: 200, message: "Google returned no file IDs".into() });
            }
            out.extend(ids);
        }
        out.truncate(count);
        Ok(out)
    }

    /// 409 with a preset id is success: fetches and returns the existing item.
    pub async fn create_folder(&self, meta: &NewFile) -> DResult<DriveFile> {
        let meta = NewFile { mime_type: Some(FOLDER_MIME.into()), ..meta.clone() };
        let req = self.api(Method::POST, &["files"], &[("fields", FILE_FIELDS), ALL_DRIVES]).json(&meta);
        self.create(&meta, req).await
    }

    /// Server-side copy. NotFound is returned at once: the caller decides about sharing delay.
    pub async fn copy(&self, src_id: &str, meta: &NewFile) -> DResult<DriveFile> {
        let req = self.api(Method::POST, &["files", src_id, "copy"], &[("fields", FILE_FIELDS), ALL_DRIVES]);
        self.create(meta, req.json(meta).timeout(SLOW_CALL)).await
    }

    /// GET alt=media. With offset > 0 sends a Range header and requires 206.
    pub async fn download(&self, id: &str, offset: u64) -> DResult<Response> {
        let mut req = self.inner.down.get(url(&self.inner.api, &["files", id], &[("alt", "media"), ALL_DRIVES]));
        if offset > 0 {
            req = req.header(RANGE, format!("bytes={offset}-"));
        }
        let mut retry = Retry::default();
        loop {
            match self.send(false, again(&req)).await {
                Ok(r) if offset > 0 && r.status() != StatusCode::PARTIAL_CONTENT => {
                    let message = "Google ignored the start position of the download".into();
                    return Err(DriveError::Http { status: r.status().as_u16(), message });
                }
                Ok(r) => return Ok(r),
                Err(f) => retry.wait(&self.inner, f).await?,
            }
        }
    }

    /// One request for small files (<= 5 MB).
    pub async fn upload_multipart(&self, meta: &NewFile, data: Bytes) -> DResult<DriveFile> {
        let json = serde_json::to_string(meta).expect("metadata is valid JSON");
        let boundary = loop {
            let b = format!("igd-{:032x}", rand::random::<u128>());
            if !json.contains(&b) && !data.windows(b.len()).any(|w| w == b.as_bytes()) {
                break b;
            }
        };
        let head = format!(
            "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{json}\r\n--{boundary}\r\nContent-Type: {}\r\n\r\n",
            media_type(meta)
        );
        let tail = format!("\r\n--{boundary}--\r\n");
        let body = Bytes::from([head.as_bytes(), &data, tail.as_bytes()].concat());
        let query = [("uploadType", "multipart"), ("fields", FILE_FIELDS), ALL_DRIVES];
        let req = self
            .inner
            .up
            .post(url(&self.inner.upload, &["files"], &query))
            .header(CONTENT_TYPE, format!("multipart/related; boundary={boundary}"))
            .timeout(SLOW_CALL)
            .body(body);
        self.create(meta, req).await
    }

    /// Start a resumable session. Returns the session URI.
    pub async fn upload_start(&self, meta: &NewFile, size: u64) -> DResult<String> {
        let query = [("uploadType", "resumable"), ("fields", FILE_FIELDS), ALL_DRIVES];
        let req = self
            .inner
            .meta
            .post(url(&self.inner.upload, &["files"], &query))
            .header("X-Upload-Content-Length", size)
            .header("X-Upload-Content-Type", media_type(meta))
            .json(meta);
        let reply = self.call(true, req).await?;
        let session = reply.headers.get(LOCATION).and_then(|v| v.to_str().ok()).unwrap_or_default();
        self.session_url(session)?;
        Ok(session.into())
    }

    /// File data and the token only go to the configured server or to Google.
    fn session_url(&self, session: &str) -> DResult<Url> {
        let trusted = |u: &Url| {
            let google = |h: &str| h == "googleapis.com" || h.ends_with(".googleapis.com");
            u.origin() == self.inner.upload.origin() || (u.scheme() == "https" && u.host_str().is_some_and(google))
        };
        Url::parse(session)
            .ok()
            .filter(trusted)
            .ok_or_else(|| DriveError::Http { status: 200, message: "bad upload session address".into() })
    }

    /// PUT bytes offset..total as one streaming request. Never retried inside: the body is used once.
    pub async fn upload_put(
        &self,
        session: &str,
        offset: u64,
        total: u64,
        body: reqwest::Body,
    ) -> DResult<UploadStatus> {
        let len = total.saturating_sub(offset);
        let range = match len {
            0 => format!("bytes */{total}"),
            _ => format!("bytes {offset}-{}/{total}", total - 1),
        };
        let req = self
            .inner
            .up
            .put(self.session_url(session)?)
            .header(CONTENT_LENGTH, len)
            .header(CONTENT_RANGE, range)
            // Only a safety net so that a dead upload cannot hang forever: allows 16 KiB/s.
            .timeout(SLOW_CALL + Duration::from_secs(len / 16384))
            .body(body);
        upload_result(self.fetch(true, req).await.map_err(|f| f.err))
    }

    pub async fn upload_status(&self, session: &str, total: u64) -> DResult<UploadStatus> {
        let req = self
            .inner
            .up
            .put(self.session_url(session)?)
            .header(CONTENT_LENGTH, 0)
            .header(CONTENT_RANGE, format!("bytes */{total}"))
            .timeout(Duration::from_secs(60))
            .body(Bytes::new());
        upload_result(self.call(true, req).await)
    }

    pub async fn trash(&self, id: &str) -> DResult<()> {
        let req = self.api(Method::PATCH, &["files", id], &[("fields", "id"), ALL_DRIVES]);
        self.call(true, req.json(&json!({"trashed": true}))).await.map(drop)
    }

    pub async fn list_permissions(&self, id: &str) -> DResult<Vec<Permission>> {
        #[derive(Default, Deserialize)]
        #[serde(rename_all = "camelCase", default)]
        struct Page {
            permissions: Vec<Permission>,
            next_page_token: Option<String>,
        }
        let fields = format!("permissions({PERMISSION_FIELDS}),nextPageToken");
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = vec![("pageSize", "100"), ("fields", &fields), ALL_DRIVES];
            query.extend(token.as_deref().map(|t| ("pageToken", t)));
            let req = self.api(Method::GET, &["files", id, "permissions"], &query);
            let page: Page = self.call(false, req).await?.json()?;
            out.extend(page.permissions);
            token = page.next_page_token.filter(|t| !t.is_empty());
            if token.is_none() {
                return Ok(out);
            }
        }
    }

    /// type=user, sendNotificationEmail=false.
    pub async fn create_permission(&self, id: &str, email: &str, role: &str) -> DResult<Permission> {
        let query = [("sendNotificationEmail", "false"), ("fields", PERMISSION_FIELDS), ALL_DRIVES];
        let body = json!({"type": "user", "role": role, "emailAddress": email});
        // Safe to repeat: a user has only one permission per file.
        self.call(true, self.api(Method::POST, &["files", id, "permissions"], &query).json(&body)).await?.json()
    }

    /// NotFound counts as success.
    pub async fn delete_permission(&self, id: &str, permission_id: &str) -> DResult<()> {
        let path = ["files", id, "permissions", permission_id];
        match self.call(true, self.api(Method::DELETE, &path, &[ALL_DRIVES])).await {
            Ok(_) | Err(DriveError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

fn again(req: &RequestBuilder) -> RequestBuilder {
    req.try_clone().expect("retried requests have no streaming body")
}

fn url(base: &Url, path: &[&str], query: &[(&str, &str)]) -> Url {
    let mut u = base.clone();
    u.path_segments_mut().expect("API base is an http URL").extend(path);
    u.query_pairs_mut().extend_pairs(query);
    u
}

fn named_query(parent: &str, name: &str) -> String {
    format!("{} in parents and name = {} and trashed=false", quote(parent), quote(name))
}

fn media_type(meta: &NewFile) -> &str {
    meta.mime_type.as_deref().unwrap_or("application/octet-stream")
}

fn upload_result(reply: DResult<Reply>) -> DResult<UploadStatus> {
    match reply {
        Ok(r) if r.status == StatusCode::PERMANENT_REDIRECT => {
            let last = r.headers.get(RANGE).and_then(|v| v.to_str().ok()?.rsplit('-').next()?.parse::<u64>().ok());
            Ok(UploadStatus::Offset(last.map_or(0, |n| n + 1)))
        }
        Ok(r) => r.json().map(UploadStatus::Done),
        Err(DriveError::NotFound(_) | DriveError::Http { status: 410, .. }) => Ok(UploadStatus::Expired),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        extract::{Request, State},
        response::Response as Reply,
        Router,
    };
    use std::{
        collections::HashMap,
        sync::atomic::{AtomicUsize, Ordering},
    };

    /// What the server saw: method, path, query, headers, body.
    struct Seen {
        method: String,
        path: String,
        query: HashMap<String, String>,
        headers: HeaderMap,
        body: Vec<u8>,
    }
    type Handler = Arc<dyn Fn(usize, &Seen) -> Reply + Send + Sync>;
    type Log = Arc<Mutex<Vec<Seen>>>;

    fn reply(status: u16, body: Value) -> Reply {
        Reply::builder().status(status).body(Body::from(body.to_string())).unwrap()
    }
    fn error(status: u16, reason: &str) -> Reply {
        reply(status, json!({"error": {"code": status, "message": "m", "errors": [{"reason": reason}]}}))
    }

    /// Starts a server; `f` gets the request number (from 0) and the request.
    async fn serve_as(
        auth: Arc<dyn TokenProvider>,
        f: impl Fn(usize, &Seen) -> Reply + Send + Sync + 'static,
    ) -> (DriveClient, Log) {
        async fn handle(State((f, log)): State<(Handler, Log)>, req: Request) -> Reply {
            let (parts, body) = req.into_parts();
            let query = url::form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes());
            let seen = Seen {
                method: parts.method.to_string(),
                path: parts.uri.path().into(),
                query: query.into_owned().collect(),
                headers: parts.headers,
                body: axum::body::to_bytes(body, usize::MAX).await.unwrap().to_vec(),
            };
            let mut log = log.lock().unwrap();
            let r = f(log.len(), &seen);
            log.push(seen);
            r
        }
        let log = Log::default();
        let app = Router::new().fallback(handle).with_state((Arc::new(f) as Handler, log.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let opts = ClientOptions {
            api_base: format!("{base}/api"),
            upload_base: format!("{base}/upload"),
            tps: 1000.0,
            retries: 3,
            backoff_ms: 1,
        };
        (DriveClient::new(auth, opts, Progress::new(crate::progress::Display::Off)), log)
    }
    async fn serve(f: impl Fn(usize, &Seen) -> Reply + Send + Sync + 'static) -> (DriveClient, Log) {
        serve_as(Arc::new(crate::auth::StaticToken("t".into())), f).await
    }
    fn native_meta() -> NewFile {
        NewFile {
            name: "Bob's doc".into(),
            parents: vec!["p".into()],
            app_properties: HashMap::from([(PROP_SRC.into(), "s".into())]),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn rate_limit_then_ok() {
        let (c, log) = serve(|n, _| match n {
            0 => error(429, "rateLimitExceeded"),
            1 => error(403, "userRateLimitExceeded"),
            _ => reply(200, json!({"id": "a/b", "size": "7"})),
        })
        .await;
        let f = c.get("a/b").await.unwrap();
        assert_eq!((f.id.as_str(), f.size), ("a/b", Some(7)));
        let log = log.lock().unwrap();
        assert_eq!(log.len(), 3);
        assert_eq!(log[0].path, "/api/files/a%2Fb");
        assert_eq!(log[0].query["supportsAllDrives"], "true");
        let t = c.inner.progress.totals();
        assert_eq!((t.retries, t.throttled), (2, 2));
    }

    #[tokio::test]
    async fn gives_up_and_maps_errors() {
        let (c, log) = serve(|_, r| match r.path.rsplit('/').next().unwrap() {
            "slow" => error(403, "rateLimitExceeded"),
            "share" => error(403, "sharingRateLimitExceeded"),
            "daily" => error(403, "dailyLimitExceeded"),
            "full" => error(403, "storageQuotaExceeded"),
            "no" => error(403, "insufficientFilePermissions"),
            "gone" => error(404, "notFound"),
            _ => Reply::builder().status(502).body(Body::from("<html>")).unwrap(),
        })
        .await;
        let calls = || std::mem::take(&mut *log.lock().unwrap()).len();
        assert!(matches!(c.get("slow").await, Err(DriveError::RateLimited(_))));
        assert_eq!(calls(), 4);
        assert!(matches!(c.get("share").await, Err(DriveError::RateLimited(_))));
        assert_eq!(calls(), 3);
        assert!(matches!(c.get("daily").await, Err(DriveError::RateLimited(_))));
        assert!(matches!(c.get("full").await, Err(DriveError::StorageFull(_))));
        assert!(matches!(c.get("no").await, Err(DriveError::Forbidden { .. })));
        assert!(matches!(c.get("gone").await, Err(DriveError::NotFound(_))));
        assert_eq!(calls(), 4);
        let e = c.get("html").await.unwrap_err();
        assert_eq!(e.to_string(), "HTTP 502: Bad Gateway");
        assert_eq!(calls(), 4);
    }

    #[tokio::test]
    async fn rejected_token_is_replaced_once() {
        #[derive(Default)]
        struct Tokens(AtomicUsize);
        #[async_trait::async_trait]
        impl TokenProvider for Tokens {
            async fn token(&self) -> anyhow::Result<String> {
                Ok(format!("t{}", self.0.load(Ordering::SeqCst)))
            }
            async fn invalidate(&self, rejected: &str) {
                assert_eq!(rejected, self.token().await.unwrap());
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let (c, log) = serve_as(Arc::new(Tokens::default()), |_, r| {
            if r.path.ends_with("ok") && r.headers["authorization"] == "Bearer t1" {
                reply(200, json!({"id": "ok"}))
            } else {
                error(401, "authError")
            }
        })
        .await;
        assert_eq!(c.get("ok").await.unwrap().id, "ok");
        assert_eq!(log.lock().unwrap().len(), 2);
        assert!(matches!(c.get("bad").await, Err(DriveError::Auth(_))));
        assert_eq!(log.lock().unwrap().len(), 4);
    }

    #[tokio::test]
    async fn conflict_with_preset_id() {
        let (c, _) = serve(|_, r| match (r.method.as_str(), r.path.as_str()) {
            ("POST", _) => error(409, "fileIdInUse"),
            (_, "/api/files/live") => reply(200, json!({"id": "live"})),
            _ => reply(200, json!({"id": "old", "trashed": true})),
        })
        .await;
        let meta = |id: &str| NewFile { id: Some(id.into()), ..native_meta() };
        assert_eq!(c.create_folder(&meta("live")).await.unwrap().id, "live");
        assert_eq!(c.copy("s", &meta("live")).await.unwrap().id, "live");
        assert_eq!(c.upload_multipart(&meta("live"), Bytes::from("x")).await.unwrap().id, "live");
        assert!(matches!(c.copy("s", &meta("old")).await, Err(DriveError::Conflict(_))));
    }

    #[tokio::test]
    async fn copy_that_failed_but_worked_is_not_repeated() {
        let (c, log) = serve(|_, r| {
            if r.method == "POST" {
                return error(500, "backendError");
            }
            assert_eq!(r.query["q"], "'p' in parents and name = 'Bob\\'s doc' and trashed=false");
            let file = |id: &str, src: &str, created: chrono::DateTime<chrono::Utc>| json!({"id": id, "name": "Bob's doc", "createdTime": created, "appProperties": {PROP_SRC: src}});
            let now = chrono::Utc::now();
            reply(200, json!({"files": [file("other", "x", now), file("old", "s", now - chrono::TimeDelta::hours(1)), file("new", "s", now)]}))
        })
        .await;
        assert_eq!(c.copy("s", &native_meta()).await.unwrap().id, "new");
        assert_eq!(log.lock().unwrap().iter().filter(|r| r.method == "POST").count(), 1);
    }

    #[tokio::test]
    async fn copy_is_repeated_when_nothing_was_made() {
        let (c, log) = serve(|n, r| match (n, r.method.as_str()) {
            (0, _) => error(503, "backendError"),
            (_, "GET") => reply(200, json!({"files": []})),
            _ => reply(200, json!({"id": "new"})),
        })
        .await;
        assert_eq!(c.copy("s", &native_meta()).await.unwrap().id, "new");
        assert_eq!(log.lock().unwrap().len(), 3);
        // Without the source mark we cannot look, so there must be no second try.
        let (c, log) = serve(|_, _| error(503, "backendError")).await;
        let meta = NewFile { app_properties: HashMap::new(), ..native_meta() };
        assert!(matches!(c.copy("s", &meta).await, Err(DriveError::Http { status: 503, .. })));
        assert_eq!(log.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn empty_multi_parent_list_is_checked_per_parent() {
        let (c, log) = serve(|_, r| match r.query["q"].as_str() {
            "('b' in parents) and trashed=false" => reply(200, json!({"files": [{"id": "f"}]})),
            _ => reply(200, json!({"files": []})),
        })
        .await;
        assert_eq!(c.list_children(&["a".into(), "b".into()]).await.unwrap()[0].id, "f");
        let log = log.lock().unwrap();
        assert_eq!(log.len(), 3);
        assert_eq!(log[0].query["q"], "('a' in parents or 'b' in parents) and trashed=false");
        assert_eq!(log[0].query["includeItemsFromAllDrives"], "true");
    }

    #[tokio::test]
    async fn pages_and_restart_after_bad_token() {
        let (c, log) = serve(|n, r| match (n, r.query.get("pageToken").map(String::as_str)) {
            (1, Some("2")) => error(400, "invalid"),
            (_, None) => reply(200, json!({"files": [{"id": "a"}], "nextPageToken": "2"})),
            _ => reply(200, json!({"files": [{"id": "b"}]})),
        })
        .await;
        let ids: Vec<_> = c.list_children(&["p".into()]).await.unwrap().into_iter().map(|f| f.id).collect();
        assert_eq!(ids, ["a", "b"]);
        assert_eq!(log.lock().unwrap().len(), 4);
    }

    #[tokio::test]
    async fn generates_ids_in_batches() {
        let (c, log) = serve(|n, r| {
            let count: usize = r.query["count"].parse().unwrap();
            reply(200, json!({"ids": (0..count).map(|i| format!("{n}-{i}")).collect::<Vec<_>>()}))
        })
        .await;
        assert_eq!(c.generate_ids(1500).await.unwrap().len(), 1500);
        assert_eq!(log.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn resumable_upload() {
        let (c, log) = serve(|_, r| {
            let resume = |range: Option<&str>| {
                let mut b = Reply::builder().status(308);
                if let Some(v) = range {
                    b = b.header("Range", v);
                }
                b.body(Body::empty()).unwrap()
            };
            let origin = format!("http://{}", r.headers["host"].to_str().unwrap());
            let location = |l: String| Reply::builder().header("Location", l).body(Body::empty()).unwrap();
            match (r.method.as_str(), r.path.as_str()) {
                ("POST", _) if r.headers["x-upload-content-length"] == "666" => location("https://evil.com/s".into()),
                ("POST", _) => location(format!("{origin}/s")),
                (_, "/expired") => error(404, "notFound"),
                (_, "/gone") => error(410, "gone"),
                _ => match r.headers["content-range"].to_str().unwrap() {
                    "bytes */10" => resume(None),
                    "bytes */11" => resume(Some("bytes=0-4")),
                    _ => reply(200, json!({"id": "done"})),
                },
            }
        })
        .await;
        assert!(c.upload_start(&native_meta(), 666).await.is_err());
        let s = c.upload_start(&native_meta(), 10).await.unwrap();
        assert!(matches!(c.upload_status(&s, 10).await, Ok(UploadStatus::Offset(0))));
        assert!(matches!(c.upload_status(&s, 11).await, Ok(UploadStatus::Offset(5))));
        let chunks = futures::stream::iter(["ab", "cde"].map(Ok::<_, std::io::Error>));
        let done = c.upload_put(&s, 5, 10, reqwest::Body::wrap_stream(chunks)).await;
        assert!(matches!(done, Ok(UploadStatus::Done(f)) if f.id == "done"));
        for path in ["/expired", "/gone"] {
            let session = s.replace("/s", path);
            assert!(matches!(c.upload_status(&session, 10).await, Ok(UploadStatus::Expired)));
        }
        let log = log.lock().unwrap();
        let put = log.iter().find(|r| r.body == b"abcde").unwrap();
        assert_eq!(put.headers["content-range"], "bytes 5-9/10");
        assert_eq!(put.headers["content-length"], "5");
        assert!(!put.headers.contains_key("transfer-encoding"));
    }

    #[tokio::test]
    async fn multipart_body() {
        let (c, log) = serve(|_, _| reply(200, json!({"id": "m"}))).await;
        c.upload_multipart(&native_meta(), Bytes::from("DATA")).await.unwrap();
        let log = log.lock().unwrap();
        let boundary = log[0].headers["content-type"].to_str().unwrap().split("boundary=").nth(1).unwrap();
        let body = String::from_utf8(log[0].body.clone()).unwrap();
        let parts: Vec<_> = body.split(&format!("--{boundary}")).collect();
        assert_eq!(parts.len(), 4);
        assert!(parts[1].contains("\"name\":\"Bob's doc\""));
        assert_eq!(parts[2], "\r\nContent-Type: application/octet-stream\r\n\r\nDATA\r\n");
        assert_eq!(parts[3], "--\r\n");
    }

    #[tokio::test]
    async fn download_range_needs_206() {
        let (c, _) = serve(|_, r| match r.path.as_str() {
            "/api/files/good" => {
                let status = if r.headers.get("range").is_some_and(|v| v == "bytes=3-") { 206 } else { 200 };
                Reply::builder().status(status).body(Body::from("x")).unwrap()
            }
            "/api/files/abuse" => error(403, "cannotDownloadAbusiveFile"),
            _ => reply(200, json!("whole file")),
        })
        .await;
        assert_eq!(c.download("good", 0).await.unwrap().status(), 200);
        assert_eq!(c.download("good", 3).await.unwrap().status(), 206);
        assert!(c.download("whole", 3).await.is_err());
        let e = c.download("abuse", 0).await.unwrap_err();
        assert!(matches!(e, DriveError::Forbidden { reason, .. } if reason == "cannotDownloadAbusiveFile"));
    }

    #[tokio::test]
    async fn permissions() {
        let (c, _) = serve(|_, r| match (r.method.as_str(), r.query.contains_key("pageToken")) {
            ("DELETE", _) => error(404, "notFound"),
            ("POST", _) => {
                assert_eq!(r.query["sendNotificationEmail"], "false");
                reply(200, json!({"id": "1", "type": "user"}))
            }
            (_, false) => reply(200, json!({"permissions": [{"id": "1"}], "nextPageToken": "n"})),
            _ => reply(200, json!({"permissions": [{"id": "2"}]})),
        })
        .await;
        assert_eq!(c.list_permissions("f").await.unwrap().len(), 2);
        assert_eq!(c.create_permission("f", "a@b.c", "reader").await.unwrap().kind, "user");
        c.delete_permission("f", "1").await.unwrap();
    }

    #[tokio::test]
    async fn limiter_paces_cuts_and_recovers() {
        let l = Limiter::new(100.0);
        let start = Instant::now();
        for _ in 0..14 {
            l.acquire().await;
        }
        assert!(start.elapsed() >= Duration::from_millis(95));
        let rate = || l.state.lock().unwrap().rate;
        l.cut();
        l.cut(); // same moment: counts once
        assert_eq!(rate(), 50.0);
        l.success();
        assert!((rate() - 50.1).abs() < 1e-9);
        for _ in 0..1000 {
            l.success();
        }
        assert_eq!(rate(), 100.0);
        for _ in 0..10 {
            l.state.lock().unwrap().last_cut = None;
            l.cut();
        }
        assert_eq!(rate(), 1.0);
    }
}
