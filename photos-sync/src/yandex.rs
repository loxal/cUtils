// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::collections::BTreeSet;
use std::env;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, bail, ensure};
use reqwest::{
    Method, StatusCode, Url,
    blocking::{Body, Client, Request, RequestBuilder, Response},
    header::{AUTHORIZATION, HeaderValue, LOCATION, RETRY_AFTER},
    redirect::Policy,
};
use serde::{Deserialize, de::IgnoredAny};
use sha2::{Digest, Sha256};

const API: &str = "https://cloud-api.yandex.net/v1/disk";
const FILE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
const MIN_TRANSFER_TIMEOUT_SECS: u64 = 300;
const CONSERVATIVE_TRANSFER_BPS: u64 = 16 * 1024;
const STALL_TIMEOUT: Duration = Duration::from_secs(300);

fn transfer_timeout_for(bytes: u64) -> Duration {
    let secs = bytes
        .div_ceil(CONSERVATIVE_TRANSFER_BPS)
        .max(MIN_TRANSFER_TIMEOUT_SECS)
        .min(FILE_TIMEOUT.as_secs());
    Duration::from_secs(secs)
}
const PROGRESS_LOG_THRESHOLD_BYTES: u64 = 50 * 1024 * 1024;
const PROGRESS_LOG_INTERVAL: Duration = Duration::from_secs(60);
const GET_RETRY_DELAYS: [u64; 8] = [2, 4, 8, 16, 32, 60, 60, 60];
const LIST_PAGE_SIZE: u64 = 1000;
const LIST_FIELDS: &str = concat!(
    "path,type,size,sha256,resource_id,public_url,public_key,share,",
    "_embedded.path,_embedded.offset,_embedded.limit,_embedded.total,",
    "_embedded.items.path,_embedded.items.type,_embedded.items.size,",
    "_embedded.items.sha256,_embedded.items.resource_id,",
    "_embedded.items.preview,_embedded.items.media_type,_embedded.items.mime_type,",
    "_embedded.items.public_url,_embedded.items.public_key,_embedded.items.share",
);
const RESOURCE_FIELDS: &str =
    "path,type,size,sha256,resource_id,preview,media_type,mime_type,public_key,public_url,share";
const ROOT_FIELDS: &str = "path,type,resource_id,share,public_url,public_key";
const EMPTY_ROOT_FIELDS: &str = concat!(
    "path,type,resource_id,share,public_url,public_key,",
    "_embedded.path,_embedded.offset,_embedded.limit,_embedded.total,_embedded.items.path",
);

pub struct Disk {
    http: Client,
    api_base: String,
    authorization: HeaderValue,
    matched_login: String,
    available: u64,
    max_file_size: Option<u64>,
    #[cfg(test)]
    allow_loopback_transfer: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedFile {
    pub path: String,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub shared: bool,
    pub resource_id: Option<String>,
    pub preview: Option<String>,
    pub media_type: Option<String>,
    pub mime_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedDir {
    pub path: String,
    pub shared: bool,
    pub resource_id: Option<String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct FolderListing {
    pub files: Vec<ListedFile>,
    pub dirs: Vec<String>,
    pub shared_dirs: Vec<ListedDir>,
    pub root_shared: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadFailureKind {
    PreConnect,
    ClientError(u16),
    ServerError(u16),
    UncertainTransfer,
}

#[derive(Debug)]
pub struct UploadError {
    pub kind: UploadFailureKind,
    pub error: anyhow::Error,
}

impl std::fmt::Display for UploadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.error)
    }
}

impl std::error::Error for UploadError {}

#[derive(Deserialize)]
struct DriveInfo {
    user: DiskUser,
    total_space: u64,
    used_space: u64,
    max_file_size: Option<u64>,
}

#[derive(Deserialize)]
struct DiskUser {
    login: String,
}

#[derive(Deserialize)]
struct Resource {
    path: String,
    #[serde(rename = "type")]
    kind: String,
    size: Option<u64>,
    sha256: Option<String>,
    resource_id: Option<String>,
    preview: Option<String>,
    media_type: Option<String>,
    mime_type: Option<String>,
    public_key: Option<String>,
    public_url: Option<String>,
    share: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct DirPageResponse {
    #[serde(flatten)]
    resource: Resource,
    #[serde(rename = "_embedded")]
    embedded: Option<DirEmbedded>,
}

#[derive(Deserialize)]
struct DirEmbedded {
    path: Option<String>,
    offset: u64,
    limit: u64,
    total: u64,
    items: Vec<Resource>,
}

#[derive(Deserialize)]
struct TransferLink {
    method: String,
    href: String,
    templated: bool,
    operation_id: Option<String>,
}

#[derive(Deserialize)]
struct CopyLink {
    href: String,
    #[serde(default)]
    templated: bool,
}

#[derive(Debug, Clone, Copy, Deserialize, Eq, PartialEq)]
pub enum OperationStatus {
    #[serde(rename = "failed")]
    Failed,
    #[serde(rename = "in-progress")]
    Pending,
    #[serde(rename = "success")]
    Succeeded,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize)]
struct Operation {
    status: OperationStatus,
}

pub fn valid_operation_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 512
        && !matches!(id, "." | "..")
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.~+=".contains(&c))
}

fn operation_url_for(api_base: &str, id: &str) -> Result<Url> {
    ensure!(valid_operation_id(id), "invalid Yandex operation ID");
    let mut url = Url::parse(api_base)?;
    url.path_segments_mut()
        .map_err(|_| anyhow::anyhow!("invalid Yandex API origin"))?
        .extend(["operations", id]);
    Ok(url)
}

#[cfg(test)]
fn operation_url(id: &str) -> Result<Url> {
    operation_url_for(API, id)
}

struct RequestPacer {
    next: Instant,
    blocked_until: Instant,
    gap: Duration,
    clean_streak: u32,
    error_streak: u32,
}

impl RequestPacer {
    const MIN_GAP: Duration = Duration::from_millis(65);
    const MAX_GAP: Duration = Duration::from_millis(520);
    const AIMD_STREAK: u32 = 30;
    const AIMD_STEP: Duration = Duration::from_millis(10);
    const CIRCUIT_BREAKER_THRESHOLD: u32 = 3;

    fn new(now: Instant) -> Self {
        Self {
            next: now,
            blocked_until: now,
            gap: Self::MIN_GAP,
            clean_streak: 0,
            error_streak: 0,
        }
    }

    fn slow_down(&mut self, now: Instant, delay: Duration) {
        self.clean_streak = 0;
        if now >= self.blocked_until {
            self.gap = (self.gap * 2).min(Self::MAX_GAP);
        }
        self.blocked_until = self.blocked_until.max(now + delay);
    }

    fn record_transient_failure(&mut self, now: Instant, delay: Duration) {
        self.clean_streak = 0;
        self.error_streak = self.error_streak.saturating_add(1);
        if self.error_streak >= Self::CIRCUIT_BREAKER_THRESHOLD {
            self.slow_down(now, delay);
        }
    }

    fn record_success(&mut self) {
        self.error_streak = 0;
        self.clean_streak = self.clean_streak.saturating_add(1);
        if self.clean_streak >= Self::AIMD_STREAK {
            self.clean_streak = 0;
            self.gap = self.gap.saturating_sub(Self::AIMD_STEP).max(Self::MIN_GAP);
        }
    }
}

fn pacer() -> &'static Mutex<RequestPacer> {
    static PACER: OnceLock<Mutex<RequestPacer>> = OnceLock::new();
    PACER.get_or_init(|| Mutex::new(RequestPacer::new(Instant::now())))
}

fn await_request_slot() -> Result<()> {
    loop {
        let delay = {
            let mut gate = pacer()
                .lock()
                .map_err(|_| anyhow::anyhow!("request pacing failed"))?;
            let now = Instant::now();
            let next = gate.next.max(gate.blocked_until);
            if now >= next {
                gate.next = now + gate.gap;
                return Ok(());
            }
            next.saturating_duration_since(now)
        };
        thread::sleep(delay.min(Duration::from_secs(1)));
    }
}

fn retry_delay(value: Option<&str>, fallback: u64, now: SystemTime) -> Result<Duration> {
    let given = match value.map(str::trim) {
        Some(s) if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) => Duration::from_secs(
            s.parse::<u64>()
                .context("Yandex requested an excessive cooldown")?,
        ),
        Some(s) => httpdate::parse_http_date(s)
            .ok()
            .and_then(|date| date.duration_since(now).ok())
            .unwrap_or_default(),
        None => Duration::ZERO,
    };
    ensure!(
        given <= Duration::from_secs(600),
        "Yandex requested a cooldown longer than ten minutes"
    );
    let seconds = given.as_secs() + u64::from(given.subsec_nanos() != 0);
    Ok(Duration::from_secs(seconds.max(fallback)))
}

fn response_cooldown(response: &Response, fallback: u64) -> Result<()> {
    let value = response
        .headers()
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok());
    let delay = retry_delay(value, fallback, SystemTime::now())?;
    pacer()
        .lock()
        .map_err(|_| anyhow::anyhow!("request pacing failed"))?
        .slow_down(Instant::now(), delay);
    eprintln!("provider_cooldown_seconds={}", delay.as_secs());
    Ok(())
}

fn may_retry(method: &Method, attempt: usize) -> bool {
    *method == Method::GET && attempt + 1 < GET_RETRY_DELAYS.len()
}

fn is_retryable_http_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 429 | 500 | 502 | 503 | 504)
}

#[cfg(test)]
fn should_retry_http(method: &Method, status: StatusCode, attempt: usize) -> bool {
    may_retry(method, attempt) && is_retryable_http_status(status)
}

fn send(request: RequestBuilder) -> Result<Response> {
    send_with_policy(request, false)
}

fn send_idempotent(request: RequestBuilder) -> Result<Response> {
    send_with_policy(request, true)
}

fn send_with_policy(request: RequestBuilder, allow_idempotent_non_get: bool) -> Result<Response> {
    let build = request
        .try_clone()
        .context("cannot check Yandex request method")?
        .build()
        .map_err(reqwest::Error::without_url)?;
    let method = build.method();
    for (attempt, delay) in GET_RETRY_DELAYS.into_iter().enumerate() {
        let can_retry = may_retry(method, attempt)
            || (allow_idempotent_non_get
                && *method == Method::PUT
                && attempt + 1 < GET_RETRY_DELAYS.len());
        let copy = request
            .try_clone()
            .context("cannot prepare Yandex API request")?;
        await_request_slot()?;
        let reply = copy.send().map_err(reqwest::Error::without_url);
        if let Ok(response) = &reply {
            let status = response.status();
            if status == StatusCode::TOO_MANY_REQUESTS
                || (status == StatusCode::SERVICE_UNAVAILABLE
                    && response.headers().contains_key(RETRY_AFTER))
            {
                response_cooldown(response, delay)?;
                if can_retry {
                    continue;
                }
            } else if can_retry && is_retryable_http_status(status) {
                if let Ok(mut gate) = pacer().lock() {
                    gate.record_transient_failure(Instant::now(), Duration::from_secs(delay));
                }
                eprintln!(
                    "provider_transient_http status={} attempt={} retry_in_seconds={delay}",
                    status.as_u16(),
                    attempt + 1
                );
                thread::sleep(Duration::from_secs(delay));
                continue;
            } else if (status.is_success() || status == StatusCode::NOT_FOUND)
                && let Ok(mut gate) = pacer().lock()
            {
                gate.record_success();
            }
        } else if can_retry {
            if let Ok(mut gate) = pacer().lock() {
                gate.record_transient_failure(Instant::now(), Duration::from_secs(delay));
            }
            eprintln!(
                "provider_transient_transport attempt={} retry_in_seconds={delay}",
                attempt + 1
            );
            thread::sleep(Duration::from_secs(delay));
            continue;
        }
        return reply.map_err(Into::into);
    }
    bail!("Yandex API retry budget exhausted")
}

struct StallGuardReader<R> {
    inner: R,
    label: String,
    total_bytes: u64,
    transferred: u64,
    last_progress: Instant,
    last_log: Instant,
    stall_timeout: Duration,
}

impl<R> StallGuardReader<R> {
    fn new(inner: R, label: String, total_bytes: u64, stall_timeout: Duration) -> Self {
        let now = Instant::now();
        Self {
            inner,
            label,
            total_bytes,
            transferred: 0,
            last_progress: now,
            last_log: now,
            stall_timeout,
        }
    }
}

impl<R: Read> Read for StallGuardReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let before = Instant::now();
        if self.transferred < self.total_bytes
            && before.duration_since(self.last_progress) >= self.stall_timeout
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "transfer stalled for {}s at {}/{} bytes",
                    self.stall_timeout.as_secs(),
                    self.transferred,
                    self.total_bytes
                ),
            ));
        }
        let count = self.inner.read(buf)?;
        let now = Instant::now();
        if self.transferred < self.total_bytes
            && now.duration_since(self.last_progress) >= self.stall_timeout
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "transfer stalled for {}s at {}/{} bytes",
                    self.stall_timeout.as_secs(),
                    self.transferred,
                    self.total_bytes
                ),
            ));
        }
        if count > 0 {
            self.transferred = self.transferred.saturating_add(count as u64);
            self.last_progress = now;
            if self.total_bytes >= PROGRESS_LOG_THRESHOLD_BYTES
                && now.duration_since(self.last_log) >= PROGRESS_LOG_INTERVAL
            {
                self.last_log = now;
                let pct = (self.transferred.saturating_mul(100))
                    .checked_div(self.total_bytes)
                    .unwrap_or(100);
                eprintln!(
                    "transfer_progress remote={} bytes={}/{} pct={pct}%",
                    self.label, self.transferred, self.total_bytes
                );
            }
        }
        Ok(count)
    }
}

// Hand back a dispatchable PUT only after the caller has durably saved the
// operation ID (or the explicit absence of one).
fn recorded_upload(
    http: &Client,
    url: Url,
    body: Body,
    timeout: Duration,
    operation_id: Option<&str>,
    before_put: impl FnOnce(Option<&str>) -> Result<()>,
) -> Result<Request> {
    let request = http
        .put(url)
        .timeout(timeout)
        .body(body)
        .build()
        .map_err(reqwest::Error::without_url)?;
    before_put(operation_id)?;
    Ok(request)
}

fn require_status(response: Response, expected: StatusCode, operation: &str) -> Result<Response> {
    ensure!(
        response.status() == expected,
        "Yandex {operation} returned HTTP {}",
        response.status()
    );
    Ok(response)
}

fn check_login_and_quota(info: &DriveInfo, expected: &[String]) -> Result<(String, u64)> {
    ensure!(
        !expected.is_empty()
            && expected
                .iter()
                .any(|cand| !cand.is_empty() && info.user.login.eq_ignore_ascii_case(cand)),
        "Yandex account does not match the expected login"
    );
    let available = info
        .total_space
        .checked_sub(info.used_space)
        .context("Yandex Disk quota is exceeded")?;
    Ok((info.user.login.clone(), available))
}

// Only hosts used by Disk's signed upload/download services, including its
// download storage redirect. OAuth is attached only to the fixed API origin.
fn signed_url(raw: &str, upload: bool) -> Result<Url> {
    let url = Url::parse(raw).context("invalid Yandex transfer URL")?;
    let host = url.host_str().unwrap_or_default();
    let allowed = if upload {
        host.split_once('.').is_some_and(|(first, suffix)| {
            first.starts_with("uploader")
                && matches!(
                    suffix,
                    "dst.yandex.net" | "disk.yandex.net" | "disk.yandex.ru"
                )
        })
    } else {
        matches!(
            host,
            "downloader.disk.yandex.ru"
                | "downloader.disk.yandex.net"
                | "downloader.disk.yandex.com"
        ) || host.ends_with(".storage.yandex.net")
    };
    ensure!(
        allowed
            && url.scheme() == "https"
            && url.port_or_known_default() == Some(443)
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "unapproved Yandex transfer URL"
    );
    Ok(url)
}

fn digest_stream(reader: impl Read, bytes: u64, expected: &str) -> Result<()> {
    let mut hasher = Sha256::new();
    let mut limited = reader.take(bytes.saturating_add(1));
    let mut buf = vec![0u8; 64 * 1024];
    let mut length = 0u64;
    loop {
        let count = limited
            .read(&mut buf)
            .map_err(|error| anyhow::anyhow!("could not read file bytes ({:?})", error.kind()))?;
        if count == 0 {
            break;
        }
        length += count as u64;
        hasher.update(&buf[..count]);
    }
    ensure!(length == bytes, "file length differs from the inventory");
    ensure!(
        crate::fs_util::hex_lower(&hasher.finalize()).eq_ignore_ascii_case(expected),
        "file SHA-256 differs from the inventory"
    );
    Ok(())
}

pub fn normalize_disk_path(remote: &str) -> Result<&str> {
    let path = remote.strip_prefix("disk:").unwrap_or(remote);
    ensure!(
        path.starts_with('/') && !path[1..].split('/').any(|p| matches!(p, "." | ".." | "")),
        "expected an absolute file or folder path on personal Yandex Disk"
    );
    Ok(path)
}

fn apply_directory_page(
    path: &str,
    page: DirPageResponse,
    offset: u64,
    expected_total: &mut Option<u64>,
    seen: &mut BTreeSet<String>,
    listing: &mut FolderListing,
    strict_private: bool,
) -> Result<(u64, u64)> {
    ensure!(
        page.resource.path.strip_prefix("disk:") == Some(path),
        "Yandex returned a different resource path"
    );
    let root_shared = page.resource.is_shared();
    if strict_private {
        ensure!(!root_shared, "destination resource is shared");
    } else if root_shared {
        listing.root_shared = true;
    }
    ensure!(
        page.resource.kind == "dir",
        "expected directory when listing Yandex folder"
    );
    let canonical_folder = format!("disk:{path}");
    let prefix = format!("{canonical_folder}/");
    let embedded = page
        .embedded
        .context("missing _embedded listing in Yandex directory response")?;
    let total = embedded.total;
    if let Some(previous) = *expected_total {
        ensure!(
            previous == total,
            "directory total changed during paginated listing"
        );
    } else {
        *expected_total = Some(total);
    }
    let item_count = embedded.items.len() as u64;
    ensure!(
        embedded.offset == offset
            && embedded.limit > 0
            && embedded.limit <= LIST_PAGE_SIZE
            && embedded
                .path
                .as_deref()
                .is_none_or(|p| p == canonical_folder)
            && item_count <= embedded.limit
            && offset
                .checked_add(item_count)
                .is_some_and(|end| end <= total),
        "inconsistent Yandex directory pagination"
    );
    for item in embedded.items {
        let child_name = item
            .path
            .strip_prefix(&prefix)
            .context("directory returned a path outside the listed folder")?;
        ensure!(
            !child_name.is_empty()
                && !child_name.contains('/')
                && !matches!(child_name, "." | "..")
                && seen.insert(item.path.clone()),
            "non-child or duplicate path in directory listing"
        );
        let shared = item.is_shared();
        if strict_private {
            ensure!(!shared, "destination resource is shared");
        }
        match item.kind.as_str() {
            "dir" => {
                if shared {
                    listing.shared_dirs.push(ListedDir {
                        path: item.path.clone(),
                        shared: true,
                        resource_id: item.resource_id,
                    });
                }
                listing.dirs.push(item.path);
            }
            "file" => listing.files.push(ListedFile {
                path: item.path,
                size: item.size,
                sha256: item.sha256,
                shared,
                resource_id: item.resource_id,
                preview: item.preview.filter(|p| !p.is_empty()),
                media_type: item.media_type.filter(|m| !m.is_empty()),
                mime_type: item.mime_type.filter(|m| !m.is_empty()),
            }),
            _ => bail!("unknown resource type in directory listing"),
        }
    }
    Ok((item_count, total))
}

impl Disk {
    pub fn connect_any(expected_logins: &[String]) -> Result<Self> {
        let token = env::var("YANDEX_DISK_TOKEN")
            .map_err(|_| anyhow::anyhow!("YANDEX_DISK_TOKEN is required as UTF-8"))?;
        Self::connect_with_token(API, expected_logins, &token, true)
    }

    fn connect_with_token(
        api_base: &str,
        expected_logins: &[String],
        token: &str,
        https_only: bool,
    ) -> Result<Self> {
        ensure!(!token.trim().is_empty(), "YANDEX_DISK_TOKEN is empty");
        let mut authorization = HeaderValue::from_str(&format!("OAuth {token}"))
            .context("invalid YANDEX_DISK_TOKEN header")?;
        authorization.set_sensitive(true);
        let http = Client::builder()
            .https_only(https_only)
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(20))
            .tcp_keepalive(Duration::from_secs(30))
            .timeout(Duration::from_secs(60))
            .build()?;
        let response = send(
            http.get(api_base)
                .header(AUTHORIZATION, authorization.clone())
                .query(&[("fields", "user.login,total_space,used_space,max_file_size")]),
        )?;
        let info = require_status(response, StatusCode::OK, "account lookup")?
            .json()
            .map_err(|_| anyhow::anyhow!("incomplete Yandex account or quota information"))?;
        let (matched_login, available) = check_login_and_quota(&info, expected_logins)?;
        Ok(Self {
            http,
            api_base: api_base.to_owned(),
            authorization,
            matched_login,
            available,
            max_file_size: info.max_file_size,
            #[cfg(test)]
            allow_loopback_transfer: !https_only,
        })
    }

    #[cfg(test)]
    pub fn connect_for_test(
        api_base: &str,
        expected_logins: &[String],
        token: &str,
    ) -> Result<Self> {
        Self::connect_with_token(api_base, expected_logins, token, false)
    }

    pub fn matched_login(&self) -> &str {
        &self.matched_login
    }

    pub fn available_bytes(&self) -> u64 {
        self.available
    }

    pub fn check_upload_size(&self, bytes: u64) -> Result<()> {
        ensure!(
            self.max_file_size.is_none_or(|limit| bytes <= limit),
            "file exceeds the Yandex account's single-file upload limit"
        );
        Ok(())
    }

    pub fn operation_status(&self, id: &str) -> Result<OperationStatus> {
        let response = send(
            self.http
                .get(operation_url_for(&self.api_base, id)?)
                .header(AUTHORIZATION, self.authorization.clone()),
        )?;
        if matches!(response.status(), StatusCode::NOT_FOUND | StatusCode::GONE) {
            return Ok(OperationStatus::Unknown);
        }
        let operation: Operation = require_status(response, StatusCode::OK, "operation lookup")?
            .json()
            .map_err(|_| anyhow::anyhow!("invalid Yandex operation status"))?;
        Ok(operation.status)
    }

    fn request(&self, method: Method, endpoint: &str, remote: &str) -> RequestBuilder {
        self.http
            .request(method, format!("{}/resources{endpoint}", self.api_base))
            .header(AUTHORIZATION, self.authorization.clone())
            .query(&[("path", remote)])
    }

    fn resource(&self, remote: &str) -> Result<Option<Resource>> {
        let path = normalize_disk_path(remote)?;
        let response = send(
            self.request(Method::GET, "", remote)
                .query(&[("fields", RESOURCE_FIELDS)]),
        )?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let resource: Resource = require_status(response, StatusCode::OK, "resource lookup")?
            .json()
            .map_err(|_| anyhow::anyhow!("incomplete Yandex resource metadata"))?;
        resource.check_private_path(path)?;
        Ok(Some(resource))
    }

    pub fn check_root(&self, remote: &str, expected_resource_id: &str) -> Result<()> {
        let path = normalize_disk_path(remote)?;
        let response = send(
            self.request(Method::GET, "", remote)
                .query(&[("fields", ROOT_FIELDS)]),
        )?;
        let resource: Resource = require_status(response, StatusCode::OK, "mirror root lookup")?
            .json()
            .map_err(|_| anyhow::anyhow!("incomplete Yandex mirror root metadata"))?;
        resource.check_private_path(path)?;
        ensure!(
            resource.kind == "dir",
            "mirror root is not a Yandex directory"
        );
        ensure!(
            resource.resource_id.as_deref() == Some(expected_resource_id),
            "mirror root resource_id does not match the attested root receipt"
        );
        Ok(())
    }

    pub fn empty_root_probe(&self, remote: &str, expected_resource_id: &str) -> Result<bool> {
        let path = normalize_disk_path(remote)?;
        let canonical_folder = format!("disk:{path}");
        let response = send(self.request(Method::GET, "", &canonical_folder).query(&[
            ("limit", "1"),
            ("offset", "0"),
            ("fields", EMPTY_ROOT_FIELDS),
        ]))?;
        let page: DirPageResponse = require_status(response, StatusCode::OK, "root empty probe")?
            .json()
            .map_err(|_| anyhow::anyhow!("incomplete Yandex root probe"))?;
        page.resource.check_private_path(path)?;
        ensure!(
            page.resource.kind == "dir",
            "mirror root is not a Yandex directory"
        );
        ensure!(
            page.resource.resource_id.as_deref() == Some(expected_resource_id),
            "mirror root resource_id does not match the attested root receipt"
        );
        let embedded = page
            .embedded
            .context("missing _embedded in mirror root probe")?;
        Ok(embedded.total == 0 && embedded.items.is_empty())
    }

    pub fn list_folder(&self, remote: &str) -> Result<FolderListing> {
        self.list_folder_inner(remote, true)
    }

    pub fn list_folder_audit(&self, remote: &str) -> Result<FolderListing> {
        self.list_folder_inner(remote, false)
    }

    fn list_folder_inner(&self, remote: &str, strict_private: bool) -> Result<FolderListing> {
        let path = normalize_disk_path(remote)?;
        let canonical_folder = format!("disk:{path}");
        let mut offset = 0u64;
        let mut expected_total = None;
        let mut seen = BTreeSet::new();
        let mut listing = FolderListing::default();
        loop {
            let response = send(self.request(Method::GET, "", &canonical_folder).query(&[
                ("limit", LIST_PAGE_SIZE.to_string()),
                ("offset", offset.to_string()),
                ("sort", "name".to_owned()),
                ("fields", LIST_FIELDS.to_owned()),
            ]))?;
            let page: DirPageResponse =
                require_status(response, StatusCode::OK, "directory listing")?
                    .json()
                    .map_err(|_| anyhow::anyhow!("incomplete Yandex directory listing"))?;
            let (item_count, total) = apply_directory_page(
                path,
                page,
                offset,
                &mut expected_total,
                &mut seen,
                &mut listing,
                strict_private,
            )?;
            offset += item_count;
            if offset == total {
                return Ok(listing);
            }
            ensure!(item_count > 0, "empty nonterminal directory page");
        }
    }

    fn validate_transfer_url(&self, raw: &str, upload: bool) -> Result<Url> {
        #[cfg(test)]
        if self.allow_loopback_transfer {
            let url = Url::parse(raw).context("invalid mock transfer URL")?;
            if matches!(url.host_str(), Some("127.0.0.1" | "localhost")) {
                return Ok(url);
            }
        }
        signed_url(raw, upload)
    }

    fn transfer_link(&self, remote: &str, upload: bool) -> Result<(Url, Option<String>)> {
        let request = if upload {
            self.request(Method::GET, "/upload", remote)
                .query(&[("overwrite", "false")])
        } else {
            self.request(Method::GET, "/download", remote)
        };
        let link: TransferLink = require_status(send(request)?, StatusCode::OK, "transfer link")?
            .json()
            .map_err(|_| anyhow::anyhow!("invalid Yandex transfer link"))?;
        ensure!(
            !link.templated && link.method == if upload { "PUT" } else { "GET" },
            "unexpected Yandex transfer method"
        );
        let id = link.operation_id.filter(|id| valid_operation_id(id));
        Ok((self.validate_transfer_url(&link.href, upload)?, id))
    }

    pub fn verify_download(&self, remote: &str, bytes: u64, sha256: &str) -> Result<()> {
        let (mut url, _) = self.transfer_link(remote, false)?;
        let timeout = transfer_timeout_for(bytes);
        for _ in 0..5 {
            let response = send(self.http.get(url).timeout(timeout))?;
            if response.status().is_redirection() {
                let location = response
                    .headers()
                    .get(LOCATION)
                    .context("missing Yandex download redirect")?
                    .to_str()?;
                url = self.validate_transfer_url(location, false)?;
                continue;
            }
            let response = require_status(response, StatusCode::OK, "original download")?;
            let guarded = StallGuardReader::new(response, remote.to_owned(), bytes, STALL_TIMEOUT);
            return digest_stream(guarded, bytes, sha256)
                .context("Yandex original failed verification");
        }
        bail!("too many Yandex download redirects")
    }

    pub fn fetch_file_digest(&self, remote: &str) -> Result<Option<(Option<u64>, Option<String>)>> {
        let Some(resource) = self.resource(remote)? else {
            return Ok(None);
        };
        ensure!(resource.kind == "file", "expected file resource");
        Ok(Some((resource.size, resource.sha256)))
    }

    pub fn check_object(&self, remote: &str, bytes: u64, sha256: &str) -> Result<bool> {
        let Some(resource) = self.resource(remote)? else {
            return Ok(false);
        };
        ensure!(
            resource.kind == "file" && resource.size == Some(bytes),
            "destination path or size conflicts with the inventory"
        );
        if let Some(remote_hash) = resource.sha256.filter(|h| !h.is_empty()) {
            ensure!(
                remote_hash.eq_ignore_ascii_case(sha256),
                "destination SHA-256 conflicts with the inventory"
            );
        } else {
            self.verify_download(remote, bytes, sha256)?;
        }
        Ok(true)
    }

    pub fn check_folder(&self, remote: &str) -> Result<bool> {
        if let Some(resource) = self.resource(remote)? {
            ensure!(
                resource.kind == "dir",
                "destination folder conflicts with an existing file"
            );
            return Ok(true);
        }
        Ok(false)
    }

    pub fn check_folder_audit(&self, remote: &str) -> Result<Option<bool>> {
        let path = normalize_disk_path(remote)?;
        let response = send(
            self.request(Method::GET, "", remote)
                .query(&[("fields", RESOURCE_FIELDS)]),
        )?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let resource: Resource = require_status(response, StatusCode::OK, "folder audit lookup")?
            .json()
            .map_err(|_| anyhow::anyhow!("incomplete Yandex folder metadata"))?;
        ensure!(
            resource.path.strip_prefix("disk:") == Some(path),
            "Yandex returned a different resource path"
        );
        ensure!(
            resource.kind == "dir",
            "destination folder conflicts with an existing file"
        );
        Ok(Some(resource.is_shared()))
    }

    pub fn ensure_folder(&self, remote: &str) -> Result<()> {
        if self.check_folder(remote)? {
            return Ok(());
        }
        self.ensure_folder_if_missing(remote)
    }

    pub fn ensure_folder_if_missing(&self, remote: &str) -> Result<()> {
        let outcome = send_idempotent(self.request(Method::PUT, "", remote));
        if let Ok(resp) = &outcome
            && matches!(resp.status(), StatusCode::CREATED | StatusCode::CONFLICT)
            && self.check_folder(remote)?
        {
            return Ok(());
        }
        if self.check_folder(remote)? {
            return Ok(());
        }
        let response = outcome?;
        bail!(
            "destination folder check failed after HTTP {}",
            response.status()
        )
    }

    /// Server-side copy (`POST /v1/disk/resources/copy`) for identical-SHA256
    /// deduplication without consuming upload bandwidth.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn copy_resource(
        &self,
        from_remote: &str,
        to_remote: &str,
        bytes: u64,
        sha256: &str,
    ) -> Result<()> {
        self.copy_resource_inner(from_remote, to_remote, bytes, sha256, false)
    }

    /// Server-side copy skipping the redundant pre-transfer `check_object` GET
    /// when preflight already proved remote absence (`overwrite=false` remains enforced).
    pub fn copy_resource_missing(
        &self,
        from_remote: &str,
        to_remote: &str,
        bytes: u64,
        sha256: &str,
    ) -> Result<()> {
        self.copy_resource_inner(from_remote, to_remote, bytes, sha256, true)
    }

    fn copy_resource_inner(
        &self,
        from_remote: &str,
        to_remote: &str,
        bytes: u64,
        sha256: &str,
        skip_precheck: bool,
    ) -> Result<()> {
        if !skip_precheck && self.check_object(to_remote, bytes, sha256)? {
            return Ok(());
        }
        let _ = normalize_disk_path(from_remote)?;
        let _ = normalize_disk_path(to_remote)?;
        let response = send(
            self.request(Method::POST, "/copy", to_remote)
                .query(&[("from", from_remote), ("overwrite", "false")]),
        )?;
        match response.status() {
            StatusCode::CREATED => {}
            StatusCode::ACCEPTED => {
                let link: CopyLink = response
                    .json()
                    .map_err(|_| anyhow::anyhow!("invalid Yandex async copy response"))?;
                ensure!(!link.templated, "unexpected templated copy operation link");
                let op_url = Url::parse(&link.href).context("invalid copy operation href")?;
                let op_id = op_url
                    .path_segments()
                    .and_then(|mut s| s.next_back())
                    .filter(|id| valid_operation_id(id))
                    .context("missing operation ID in async copy response")?
                    .to_owned();
                for delay in [1, 2, 4, 8, 15, 30, 30, 30] {
                    thread::sleep(Duration::from_secs(delay));
                    match self.operation_status(&op_id)? {
                        OperationStatus::Succeeded => break,
                        OperationStatus::Failed => {
                            bail!("Yandex server-side copy operation failed");
                        }
                        OperationStatus::Pending | OperationStatus::Unknown => {}
                    }
                }
            }
            StatusCode::CONFLICT => {
                // Concurrent creation or existing target: verify below.
            }
            status => {
                bail!("Yandex server-side copy returned HTTP {status}");
            }
        }
        for delay in [0, 1, 2, 4, 8] {
            if delay != 0 {
                thread::sleep(Duration::from_secs(delay));
            }
            if self.check_object(to_remote, bytes, sha256)? {
                return Ok(());
            }
        }
        bail!("server-side copy target could not be verified after completion")
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn upload(
        &self,
        source: &Path,
        remote: &str,
        bytes: u64,
        sha256: &str,
        before_put: impl FnOnce(Option<&str>) -> Result<()>,
    ) -> std::result::Result<(), UploadError> {
        self.upload_inner(source, remote, bytes, sha256, before_put, false)
    }

    /// Upload skipping the redundant pre-transfer `check_object` GET when
    /// preflight already proved remote absence (`overwrite=false` remains enforced).
    pub fn upload_missing(
        &self,
        source: &Path,
        remote: &str,
        bytes: u64,
        sha256: &str,
        before_put: impl FnOnce(Option<&str>) -> Result<()>,
    ) -> std::result::Result<(), UploadError> {
        self.upload_inner(source, remote, bytes, sha256, before_put, true)
    }

    fn upload_inner(
        &self,
        source: &Path,
        remote: &str,
        bytes: u64,
        sha256: &str,
        before_put: impl FnOnce(Option<&str>) -> Result<()>,
        skip_precheck: bool,
    ) -> std::result::Result<(), UploadError> {
        let wrap_uncertain = |error: anyhow::Error| UploadError {
            kind: UploadFailureKind::UncertainTransfer,
            error,
        };
        if !skip_precheck
            && self
                .check_object(remote, bytes, sha256)
                .map_err(wrap_uncertain)?
        {
            return Ok(());
        }
        self.check_upload_size(bytes).map_err(wrap_uncertain)?;
        let mut file = File::open(source)
            .context("cannot open the inventoried source file")
            .map_err(wrap_uncertain)?;
        if !file
            .metadata()
            .map_err(|e| wrap_uncertain(e.into()))?
            .is_file()
        {
            return Err(wrap_uncertain(anyhow::anyhow!(
                "source is not a regular file"
            )));
        }
        digest_stream(&mut file, bytes, sha256)
            .context("source changed since inventory")
            .map_err(wrap_uncertain)?;
        file.rewind().map_err(|e| wrap_uncertain(e.into()))?;
        let (url, operation_id) = match self.transfer_link(remote, true) {
            Ok(link) => link,
            Err(_)
                if self
                    .check_object(remote, bytes, sha256)
                    .map_err(wrap_uncertain)? =>
            {
                return Ok(());
            }
            Err(error) => {
                return Err(UploadError {
                    kind: UploadFailureKind::PreConnect,
                    error,
                });
            }
        };
        let guarded_body =
            StallGuardReader::new(file.take(bytes), remote.to_owned(), bytes, STALL_TIMEOUT);
        let put = recorded_upload(
            &self.http,
            url,
            Body::sized(guarded_body, bytes),
            transfer_timeout_for(bytes),
            operation_id.as_deref(),
            before_put,
        )
        .map_err(wrap_uncertain)?;
        await_request_slot().map_err(wrap_uncertain)?;
        let raw_outcome = self.http.execute(put);
        let is_connect_error = raw_outcome.as_ref().is_err_and(reqwest::Error::is_connect);
        let outcome = raw_outcome
            .map_err(reqwest::Error::without_url)
            .map_err(anyhow::Error::from);
        if let Ok(response) = &outcome
            && (response.status() == StatusCode::TOO_MANY_REQUESTS
                || (response.status() == StatusCode::SERVICE_UNAVAILABLE
                    && response.headers().contains_key(RETRY_AFTER)))
        {
            let _ = response_cooldown(response, 2);
        }
        let status = outcome.as_ref().ok().map(Response::status);
        if !is_connect_error {
            for delay in [0, 1, 2, 4, 8, 15, 30] {
                if delay != 0 {
                    thread::sleep(Duration::from_secs(delay));
                }
                if self
                    .check_object(remote, bytes, sha256)
                    .map_err(wrap_uncertain)?
                {
                    return Ok(());
                }
                if status.is_some_and(|s| s.is_client_error() && s != StatusCode::CONFLICT) {
                    break;
                }
            }
        }
        match outcome {
            Ok(response) => {
                let code = response.status();
                let kind = if code.is_client_error() {
                    UploadFailureKind::ClientError(code.as_u16())
                } else if code.is_server_error() {
                    UploadFailureKind::ServerError(code.as_u16())
                } else {
                    UploadFailureKind::UncertainTransfer
                };
                Err(UploadError {
                    kind,
                    error: anyhow::anyhow!(
                        "upload remains unverified after HTTP {code}; reconcile the destination before retrying"
                    ),
                })
            }
            Err(error) => {
                let kind = if is_connect_error {
                    UploadFailureKind::PreConnect
                } else {
                    UploadFailureKind::UncertainTransfer
                };
                Err(UploadError {
                    kind,
                    error: error.context(
                        "upload outcome is uncertain; reconcile the destination before retrying",
                    ),
                })
            }
        }
    }
}

impl Resource {
    fn is_shared(&self) -> bool {
        !(self.public_url.as_ref().is_none_or(String::is_empty)
            && self.public_key.as_ref().is_none_or(String::is_empty)
            && self.share.is_none())
    }

    fn check_private_path(&self, path: &str) -> Result<()> {
        ensure!(
            self.path.strip_prefix("disk:") == Some(path),
            "Yandex returned a different resource path"
        );
        ensure!(!self.is_shared(), "destination resource is shared");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    #[test]
    fn one_rate_limit_burst_cools_all_workers_once_and_aimd_recovers() {
        let now = Instant::now();
        let mut pace = RequestPacer::new(now);
        pace.slow_down(now, Duration::from_secs(2));
        pace.slow_down(now + Duration::from_millis(100), Duration::from_secs(4));
        assert_eq!(pace.gap, Duration::from_millis(130));
        assert_eq!(pace.blocked_until, now + Duration::from_millis(4100));
        pace.slow_down(pace.blocked_until, Duration::from_secs(2));
        assert_eq!(pace.gap, Duration::from_millis(260));
        for _ in 0..RequestPacer::AIMD_STREAK {
            pace.record_success();
        }
        assert_eq!(pace.gap, Duration::from_millis(250));
        // Circuit breaker trips after 3 consecutive transient failures.
        pace.record_transient_failure(now, Duration::from_secs(2));
        pace.record_transient_failure(now, Duration::from_secs(2));
        assert_eq!(pace.gap, Duration::from_millis(250));
        pace.record_transient_failure(pace.blocked_until, Duration::from_secs(3));
        assert_eq!(pace.gap, Duration::from_millis(500));
    }

    #[test]
    fn honors_numeric_and_http_date_delays_with_a_bounded_shared_wait() {
        let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let date = httpdate::fmt_http_date(start + Duration::from_secs(7));
        assert_eq!(
            retry_delay(Some(&date), 2, start + Duration::from_millis(800)).unwrap(),
            Duration::from_secs(7)
        );
        assert_eq!(
            retry_delay(Some(&date), 8, start).unwrap(),
            Duration::from_secs(8)
        );
        assert_eq!(
            retry_delay(Some(&date), 2, start + Duration::from_secs(9)).unwrap(),
            Duration::from_secs(2)
        );
        for value in [None, Some("bad-date"), Some("0")] {
            assert_eq!(
                retry_delay(value, 4, start).unwrap(),
                Duration::from_secs(4)
            );
        }
        assert_eq!(
            retry_delay(Some(" 600 "), 2, start).unwrap(),
            Duration::from_secs(600)
        );
        assert!(retry_delay(Some("601"), 2, start).is_err());
        assert!(retry_delay(Some("999999999999999999999999999999999"), 2, start).is_err());
        assert!(
            retry_delay(
                Some(&httpdate::fmt_http_date(start + Duration::from_secs(601))),
                2,
                start
            )
            .is_err()
        );
    }

    #[test]
    fn retries_http_500_and_transient_errors_on_get_only_and_never_put() {
        assert_eq!(GET_RETRY_DELAYS, [2, 4, 8, 16, 32, 60, 60, 60]);
        let retryable = [
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
        ];
        let non_retryable = [
            StatusCode::OK,
            StatusCode::BAD_REQUEST,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::CONFLICT,
            StatusCode::NOT_IMPLEMENTED,
        ];
        for attempt in 0..=8 {
            assert_eq!(may_retry(&Method::GET, attempt), attempt < 7);
            for status in retryable {
                assert_eq!(
                    should_retry_http(&Method::GET, status, attempt),
                    attempt < 7
                );
            }
            for status in non_retryable {
                assert!(!should_retry_http(&Method::GET, status, attempt));
            }
            for method in [Method::PUT, Method::POST, Method::PATCH, Method::DELETE] {
                assert!(!may_retry(&method, attempt));
                for status in retryable.into_iter().chain(non_retryable) {
                    assert!(!should_retry_http(&method, status, attempt));
                }
            }
        }
    }

    #[test]
    fn validates_paginated_directory_listing_privacy_and_preview_fields() {
        let mut expected_total = None;
        let mut seen = BTreeSet::new();
        let mut listing = FolderListing::default();
        let page1: DirPageResponse = serde_json::from_value(serde_json::json!({
            "path": "disk:/Private",
            "type": "dir",
            "_embedded": {
                "path": "disk:/Private",
                "offset": 0,
                "limit": 200,
                "total": 2,
                "items": [
                    {"path": "disk:/Private/sub", "type": "dir"}
                ]
            }
        }))
        .unwrap();
        let (count1, total1) = apply_directory_page(
            "/Private",
            page1,
            0,
            &mut expected_total,
            &mut seen,
            &mut listing,
            true,
        )
        .unwrap();
        assert_eq!((count1, total1), (1, 2));
        let page2: DirPageResponse = serde_json::from_value(serde_json::json!({
            "path": "disk:/Private",
            "type": "dir",
            "_embedded": {
                "path": "disk:/Private",
                "offset": 1,
                "limit": 200,
                "total": 2,
                "items": [
                    {
                        "path": "disk:/Private/a.jpg",
                        "type": "file",
                        "size": 42,
                        "sha256": "abc",
                        "resource_id": "1:abc",
                        "preview": "https://downloader.disk.yandex.ru/preview/x",
                        "media_type": "image",
                        "mime_type": "image/jpeg"
                    }
                ]
            }
        }))
        .unwrap();
        let (count2, total2) = apply_directory_page(
            "/Private",
            page2,
            1,
            &mut expected_total,
            &mut seen,
            &mut listing,
            true,
        )
        .unwrap();
        assert_eq!((count2, total2), (1, 2));
        assert_eq!(listing.dirs, vec!["disk:/Private/sub"]);
        assert_eq!(
            listing.files,
            vec![ListedFile {
                path: "disk:/Private/a.jpg".into(),
                size: Some(42),
                sha256: Some("abc".into()),
                shared: false,
                resource_id: Some("1:abc".into()),
                preview: Some("https://downloader.disk.yandex.ru/preview/x".into()),
                media_type: Some("image".into()),
                mime_type: Some("image/jpeg".into()),
            }]
        );

        let shared_child: DirPageResponse = serde_json::from_value(serde_json::json!({
            "path": "disk:/Private",
            "type": "dir",
            "_embedded": {
                "path": "disk:/Private",
                "offset": 0,
                "limit": 200,
                "total": 1,
                "items": [
                    {"path": "disk:/Private/x.jpg", "type": "file", "size": 1, "public_url": "https://yadi.sk/x"}
                ]
            }
        }))
        .unwrap();
        assert!(
            apply_directory_page(
                "/Private",
                shared_child,
                0,
                &mut None,
                &mut BTreeSet::new(),
                &mut FolderListing::default(),
                true
            )
            .is_err()
        );

        // Audit mode preserves shared child instead of aborting.
        let shared_audit: DirPageResponse = serde_json::from_value(serde_json::json!({
            "path": "disk:/Private",
            "type": "dir",
            "_embedded": {
                "path": "disk:/Private",
                "offset": 0,
                "limit": 200,
                "total": 1,
                "items": [
                    {"path": "disk:/Private/x.jpg", "type": "file", "size": 1, "public_url": "https://yadi.sk/x"}
                ]
            }
        }))
        .unwrap();
        let mut audit_listing = FolderListing::default();
        apply_directory_page(
            "/Private",
            shared_audit,
            0,
            &mut None,
            &mut BTreeSet::new(),
            &mut audit_listing,
            false,
        )
        .unwrap();
        assert_eq!(audit_listing.files.len(), 1);
        assert!(audit_listing.files[0].shared);
    }

    #[test]
    fn refuses_dispatch_until_the_unsigned_put_has_a_checkpoint() {
        let client = Client::builder().build().unwrap();
        let url = signed_url(
            "https://uploader1d.dst.yandex.net/upload-target/example",
            true,
        )
        .unwrap();
        for id in [Some("example"), None] {
            let mut observed = false;
            let put = recorded_upload(
                &client,
                url.clone(),
                Body::from("body"),
                Duration::from_secs(300),
                id,
                |actual| {
                    assert_eq!(actual, id);
                    observed = true;
                    Ok(())
                },
            )
            .unwrap();
            assert!(observed);
            assert_eq!(put.method(), Method::PUT);
            assert!(!put.headers().contains_key(AUTHORIZATION));
        }
        let denied = recorded_upload(
            &client,
            url,
            Body::from("body"),
            Duration::from_secs(300),
            None,
            |_| bail!("cannot save receipt"),
        );
        assert!(denied.is_err());
    }

    #[test]
    fn operation_receipts_are_identifiers_and_unknown_states_are_preserved() {
        let upload = serde_json::json!({"href":"https://uploader1d.dst.yandex.net/upload-target/example",
            "method":"PUT","templated":false});
        assert!(
            serde_json::from_value::<TransferLink>(upload.clone())
                .unwrap()
                .operation_id
                .is_none()
        );
        let mut with_id = upload;
        with_id["operation_id"] = serde_json::json!("abcdef");
        let link: TransferLink = serde_json::from_value(with_id).unwrap();
        let id = link.operation_id.as_deref().unwrap();
        assert_eq!(
            operation_url(id).unwrap().as_str(),
            "https://cloud-api.yandex.net/v1/disk/operations/abcdef"
        );
        for invalid in [
            "",
            ".",
            "..",
            "../foo",
            "%2f",
            "https://other.invalid/id",
            "id?a=b",
            "id\n",
        ] {
            assert!(operation_url(invalid).is_err());
        }
        for (status, expected) in [
            ("failed", OperationStatus::Failed),
            ("in-progress", OperationStatus::Pending),
            ("success", OperationStatus::Succeeded),
            ("new-state", OperationStatus::Unknown),
        ] {
            let operation: Operation =
                serde_json::from_value(serde_json::json!({"status":status})).unwrap();
            assert_eq!(operation.status, expected);
        }
    }

    #[test]
    fn checks_account_aliases_and_capacity() {
        let info = || DriveInfo {
            user: DiskUser {
                login: "example@yandex.com".into(),
            },
            total_space: 100,
            used_space: 45,
            max_file_size: Some(50),
        };
        let aliases = vec!["example".to_owned(), "example@yandex.com".to_owned()];
        assert_eq!(check_login_and_quota(&info(), &aliases).unwrap().1, 55);
        assert!(check_login_and_quota(&info(), &["other".to_owned()]).is_err());
        assert!(
            check_login_and_quota(
                &DriveInfo {
                    used_space: 105,
                    ..info()
                },
                &aliases
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_shared_or_mismatched_metadata() {
        let mut metadata = serde_json::json!({"path":"disk:/Private","type":"dir"});
        let validate = |value| {
            serde_json::from_value::<Resource>(value)
                .unwrap()
                .check_private_path("/Private")
        };
        assert!(validate(metadata.clone()).is_ok());
        for field in ["public_url", "public_key", "share"] {
            metadata[field] = serde_json::json!("present");
            assert!(validate(metadata.clone()).is_err());
            metadata[field] = serde_json::Value::Null;
        }
        metadata["path"] = serde_json::json!("disk:/Elsewhere");
        assert!(validate(metadata).is_err());
    }

    #[test]
    fn only_accepts_the_expected_transfer_service() {
        let uploader = "https://uploader1d.dst.yandex.net/upload-target/example";
        assert!(signed_url(uploader, true).is_ok());
        assert!(signed_url(uploader, false).is_err());
        for url in [
            "http://uploader1d.dst.yandex.net/upload",
            "https://uploader1d.dst.yandex.net.example.org/upload",
            "https://user@uploader1d.dst.yandex.net/upload",
            "https://uploader1d.dst.yandex.net:8443/upload",
            "https://example.storage.yandex.net/upload",
        ] {
            assert!(signed_url(url, true).is_err());
        }
        assert!(signed_url("https://downloader.disk.yandex.ru/disk/example", false).is_ok());
        assert!(signed_url("https://s1.storage.yandex.net/example", false).is_ok());
    }

    #[test]
    fn checks_exact_stream_size_and_sha256() {
        let input = b"abc";
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(digest_stream(&input[..], 3, digest).is_ok());
        assert!(digest_stream(&input[..], 2, digest).is_err());
        assert!(digest_stream(&input[..], 4, digest).is_err());
        assert!(digest_stream(&b"abd"[..], 3, digest).is_err());
    }

    #[test]
    fn mock_http_connect_list_copy_and_upload_flow() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}/v1/disk");
        let upload_url = format!("http://{addr}/upload-target/obj1");
        let sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let uploaded = Arc::new(AtomicUsize::new(0));
        let copied = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let uploaded_srv = Arc::clone(&uploaded);
        let copied_srv = Arc::clone(&copied);
        let done_srv = Arc::clone(&done);

        let server = thread::spawn(move || {
            for stream in listener.incoming() {
                if done_srv.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(val) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_len = val.trim().parse().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut body = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut body);
                }
                let parts: Vec<&str> = req_line.split_whitespace().collect();
                let method = parts.first().copied().unwrap_or("");
                let target = parts.get(1).copied().unwrap_or("");

                let (status, body) = if method == "GET" && target.starts_with("/v1/disk?fields=") {
                    (
                        "200 OK",
                        r#"{"user":{"login":"sample-user"},"total_space":100000,"used_space":100,"max_file_size":50000}"#.to_owned(),
                    )
                } else if method == "GET" && target.contains("/v1/disk/resources/upload") {
                    (
                        "200 OK",
                        format!(
                            r#"{{"method":"PUT","href":"{upload_url}","templated":false,"operation_id":"op-123"}}"#
                        ),
                    )
                } else if method == "PUT" && target == "/upload-target/obj1" {
                    uploaded_srv.fetch_add(1, Ordering::SeqCst);
                    ("201 Created", "{}".to_owned())
                } else if method == "POST" && target.contains("/v1/disk/resources/copy") {
                    copied_srv.fetch_add(1, Ordering::SeqCst);
                    ("201 Created", "{}".to_owned())
                } else if method == "GET" && target.contains("a.jpg") {
                    if uploaded_srv.load(Ordering::SeqCst) > 0 {
                        (
                            "200 OK",
                            format!(
                                r#"{{"path":"disk:/Mirror/a.jpg","type":"file","size":3,"sha256":"{sha}"}}"#
                            ),
                        )
                    } else {
                        ("404 Not Found", "{}".to_owned())
                    }
                } else if method == "GET" && target.contains("b.jpg") {
                    if copied_srv.load(Ordering::SeqCst) > 0 {
                        (
                            "200 OK",
                            format!(
                                r#"{{"path":"disk:/Mirror/b.jpg","type":"file","size":3,"sha256":"{sha}"}}"#
                            ),
                        )
                    } else {
                        ("404 Not Found", "{}".to_owned())
                    }
                } else if method == "GET" && target.contains("/v1/disk/operations/op-123") {
                    ("200 OK", r#"{"status":"failed"}"#.to_owned())
                } else {
                    ("404 Not Found", "{}".to_owned())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let disk =
            Disk::connect_for_test(&base, &["sample-user".to_owned()], "test-token").unwrap();
        assert_eq!(disk.matched_login(), "sample-user");
        assert_eq!(disk.available_bytes(), 99_900);

        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), b"abc").unwrap();
        let mut saw_op = None;
        disk.upload(tmp.path(), "disk:/Mirror/a.jpg", 3, sha, |op| {
            saw_op = op.map(str::to_owned);
            Ok(())
        })
        .unwrap();
        assert_eq!(saw_op.as_deref(), Some("op-123"));
        assert_eq!(uploaded.load(Ordering::SeqCst), 1);

        disk.copy_resource("disk:/Mirror/a.jpg", "disk:/Mirror/b.jpg", 3, sha)
            .unwrap();
        assert_eq!(copied.load(Ordering::SeqCst), 1);
        assert_eq!(
            disk.operation_status("op-123").unwrap(),
            OperationStatus::Failed
        );

        done.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(addr);
        let _ = server.join();
    }

    #[test]
    fn stall_guard_and_transfer_timeout_scale_and_abort_on_stall() {
        assert_eq!(transfer_timeout_for(771), Duration::from_secs(300));
        assert!(transfer_timeout_for(500 * 1024 * 1024) > Duration::from_secs(3600));
        assert_eq!(transfer_timeout_for(u64::MAX / 2), FILE_TIMEOUT);

        struct SlowReader;
        impl Read for SlowReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                thread::sleep(Duration::from_millis(25));
                buf[0] = b'x';
                Ok(1)
            }
        }
        let mut guard = StallGuardReader::new(
            SlowReader,
            "disk:/Mirror/slow.bin".to_owned(),
            10,
            Duration::from_millis(10),
        );
        let mut buf = [0u8; 4];
        let err = guard.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn mock_http_list_audit_mkdir_retry_async_copy_and_download_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}/v1/disk");
        let dl_hop1 = format!("http://{addr}/dl-hop1");
        let dl_hop2 = format!("http://{addr}/dl-hop2");
        let op_href = format!("http://{addr}/v1/disk/operations/copy-op-1");
        let sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

        let mkdir_attempts = Arc::new(AtomicUsize::new(0));
        let copy_polls = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let mkdir_srv = Arc::clone(&mkdir_attempts);
        let copy_srv = Arc::clone(&copy_polls);
        let done_srv = Arc::clone(&done);

        let server = thread::spawn(move || {
            for stream in listener.incoming() {
                if done_srv.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                }
                let parts: Vec<&str> = req_line.split_whitespace().collect();
                let method = parts.first().copied().unwrap_or("");
                let target = parts.get(1).copied().unwrap_or("");

                if method == "GET" && target == "/dl-hop1" {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {dl_hop2}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    continue;
                }
                if method == "GET" && target == "/dl-hop2" {
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc";
                    let _ = stream.write_all(resp.as_bytes());
                    continue;
                }

                let (status, body) = if method == "GET" && target.starts_with("/v1/disk?fields=") {
                    (
                        "200 OK",
                        r#"{"user":{"login":"tester"},"total_space":10000,"used_space":0,"max_file_size":5000}"#.to_owned(),
                    )
                } else if method == "GET" && target.contains("limit=1000") {
                    (
                        "200 OK",
                        format!(
                            r#"{{"path":"disk:/Mirror","type":"dir","_embedded":{{"path":"disk:/Mirror","offset":0,"limit":200,"total":2,"items":[{{"path":"disk:/Mirror/ok.jpg","type":"file","size":3,"sha256":"{sha}","preview":"https://p","media_type":"image","mime_type":"image/jpeg"}},{{"path":"disk:/Mirror/shared.mp4","type":"file","size":3,"sha256":"{sha}","public_url":"https://yadi.sk/d/1","media_type":"video","mime_type":"video/mp4"}}]}}}}"#
                        ),
                    )
                } else if method == "PUT" && target.contains("newdir") {
                    let n = mkdir_srv.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        ("500 Internal Server Error", "{}".to_owned())
                    } else {
                        ("201 Created", "{}".to_owned())
                    }
                } else if method == "GET" && target.contains("newdir") {
                    if mkdir_srv.load(Ordering::SeqCst) >= 2 {
                        (
                            "200 OK",
                            r#"{"path":"disk:/Mirror/newdir","type":"dir"}"#.to_owned(),
                        )
                    } else {
                        ("404 Not Found", "{}".to_owned())
                    }
                } else if method == "POST" && target.contains("/v1/disk/resources/copy") {
                    (
                        "202 Accepted",
                        format!(r#"{{"href":"{op_href}","templated":false}}"#),
                    )
                } else if method == "GET" && target.contains("/v1/disk/operations/copy-op-1") {
                    let p = copy_srv.fetch_add(1, Ordering::SeqCst);
                    if p == 0 {
                        ("200 OK", r#"{"status":"in-progress"}"#.to_owned())
                    } else {
                        ("200 OK", r#"{"status":"success"}"#.to_owned())
                    }
                } else if method == "GET" && target.contains("async-copy.jpg") {
                    if copy_srv.load(Ordering::SeqCst) >= 2 {
                        (
                            "200 OK",
                            format!(
                                r#"{{"path":"disk:/Mirror/async-copy.jpg","type":"file","size":3,"sha256":"{sha}"}}"#
                            ),
                        )
                    } else {
                        ("404 Not Found", "{}".to_owned())
                    }
                } else if method == "GET" && target.contains("/v1/disk/resources/download") {
                    (
                        "200 OK",
                        format!(r#"{{"method":"GET","href":"{dl_hop1}","templated":false}}"#),
                    )
                } else {
                    ("404 Not Found", "{}".to_owned())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let disk = Disk::connect_for_test(&base, &["tester".to_owned()], "tok").unwrap();
        // list_folder strict fails on shared item; list_folder_audit succeeds and preserves preview/shared
        assert!(disk.list_folder("disk:/Mirror").is_err());
        let audit = disk.list_folder_audit("disk:/Mirror").unwrap();
        assert_eq!(audit.files.len(), 2);
        assert!(audit.files[0].preview.is_some());
        assert!(audit.files[1].shared && audit.files[1].preview.is_none());

        // ensure_folder_if_missing retries HTTP 500 idempotently
        disk.ensure_folder_if_missing("disk:/Mirror/newdir")
            .unwrap();
        assert_eq!(mkdir_attempts.load(Ordering::SeqCst), 2);

        // async 202 server-side copy polls until success
        disk.copy_resource("disk:/Mirror/ok.jpg", "disk:/Mirror/async-copy.jpg", 3, sha)
            .unwrap();
        assert!(copy_polls.load(Ordering::SeqCst) >= 2);

        // verify_download follows redirect and validates sha256
        disk.verify_download("disk:/Mirror/ok.jpg", 3, sha).unwrap();

        done.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(addr);
        let _ = server.join();
    }
}
