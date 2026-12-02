// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use anyhow::{Context, Result, bail, ensure};
use reqwest::{
    Method, StatusCode, Url,
    blocking::{Body, Client, Request, RequestBuilder, Response},
    header::{AUTHORIZATION, HeaderValue, LOCATION, RETRY_AFTER},
    redirect::Policy,
};
use serde::{Deserialize, de::IgnoredAny};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env,
    fs::File,
    io::{self, Read, Seek},
    path::Path,
    sync::{Mutex, OnceLock},
    thread,
    time::{Duration, Instant, SystemTime},
};

const API: &str = "https://cloud-api.yandex.net/v1/disk";
const FILE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
const GET_RETRY_DELAYS: [u64; 8] = [2, 4, 8, 16, 32, 60, 60, 60];
const LIST_PAGE_SIZE: u64 = 200;
const LIST_FIELDS: &str = concat!(
    "path,type,size,sha256,public_url,public_key,share,",
    "_embedded.path,_embedded.offset,_embedded.limit,_embedded.total,",
    "_embedded.items.path,_embedded.items.type,_embedded.items.size,",
    "_embedded.items.sha256,_embedded.items.public_url,",
    "_embedded.items.public_key,_embedded.items.share",
);

pub struct Disk {
    http: Client,
    authorization: HeaderValue,
    available: u64,
    max_file_size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedFile {
    pub path: String,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub shared: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct FolderListing {
    pub files: Vec<ListedFile>,
    pub dirs: Vec<String>,
}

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

#[derive(Debug, Deserialize, Eq, PartialEq)]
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

fn valid_operation_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 512
        && !matches!(id, "." | "..")
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.~+=".contains(&c))
}

fn operation_url(id: &str) -> Result<Url> {
    ensure!(valid_operation_id(id), "invalid Yandex operation ID");
    let mut url = Url::parse(API)?;
    url.path_segments_mut()
        .map_err(|_| anyhow::anyhow!("invalid Yandex API origin"))?
        .extend(["operations", id]);
    Ok(url)
}

struct RequestPacer {
    next: Instant,
    blocked_until: Instant,
    gap: Duration,
}

impl RequestPacer {
    fn new(now: Instant) -> Self {
        Self {
            next: now,
            blocked_until: now,
            gap: Duration::from_millis(65),
        }
    }

    fn slow_down(&mut self, now: Instant, delay: Duration) {
        if now >= self.blocked_until {
            self.gap = (self.gap * 2).min(Duration::from_millis(520));
        }
        self.blocked_until = self.blocked_until.max(now + delay);
    }
}

#[cfg(test)]
#[test]
fn one_rate_limit_burst_cools_all_workers_once() {
    let now = Instant::now();
    let mut pace = RequestPacer::new(now);
    pace.slow_down(now, Duration::from_secs(2));
    pace.slow_down(now + Duration::from_millis(100), Duration::from_secs(4));
    assert_eq!(pace.gap, Duration::from_millis(130));
    assert_eq!(pace.blocked_until, now + Duration::from_millis(4100));
    pace.slow_down(pace.blocked_until, Duration::from_secs(2));
    assert_eq!(pace.gap, Duration::from_millis(260));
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

fn should_retry_http(method: &Method, status: StatusCode, attempt: usize) -> bool {
    may_retry(method, attempt) && is_retryable_http_status(status)
}

fn send(request: RequestBuilder) -> Result<Response> {
    let build = request
        .try_clone()
        .context("cannot check Yandex request method")?
        .build()
        .map_err(reqwest::Error::without_url)?;
    let method = build.method();
    for (attempt, delay) in GET_RETRY_DELAYS.into_iter().enumerate() {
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
                if should_retry_http(method, status, attempt) {
                    continue;
                }
            } else if should_retry_http(method, status, attempt) {
                eprintln!(
                    "provider_transient_http status={} attempt={} retry_in_seconds={delay}",
                    status.as_u16(),
                    attempt + 1
                );
                thread::sleep(Duration::from_secs(delay));
                continue;
            }
        } else if may_retry(method, attempt) {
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

// Hand back a dispatchable PUT only after the caller has durably saved the
// operation ID (or the explicit absence of one).
fn recorded_upload(
    http: &Client,
    url: Url,
    body: Body,
    operation_id: Option<&str>,
    before_put: impl FnOnce(Option<&str>) -> Result<()>,
) -> Result<Request> {
    let request = http
        .put(url)
        .timeout(FILE_TIMEOUT)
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

fn check_login_and_quota(info: &DriveInfo, expected: &str) -> Result<u64> {
    ensure!(
        !expected.is_empty() && info.user.login.eq_ignore_ascii_case(expected),
        "Yandex account does not match the expected login"
    );
    info.total_space
        .checked_sub(info.used_space)
        .context("Yandex Disk quota is exceeded")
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
    let length = io::copy(&mut reader.take(bytes.saturating_add(1)), &mut hasher)
        .map_err(|error| anyhow::anyhow!("could not read file bytes ({:?})", error.kind()))?;
    ensure!(length == bytes, "file length differs from the inventory");
    ensure!(
        format!("{:x}", hasher.finalize()).eq_ignore_ascii_case(expected),
        "file SHA-256 differs from the inventory"
    );
    Ok(())
}

fn normalize_disk_path(remote: &str) -> Result<&str> {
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
) -> Result<(u64, u64)> {
    page.resource.check_private_path(path)?;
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
            && offset.checked_add(item_count).is_some_and(|end| end <= total),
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
        ensure!(!shared, "destination resource is shared");
        match item.kind.as_str() {
            "dir" => listing.dirs.push(item.path),
            "file" => listing.files.push(ListedFile {
                path: item.path,
                size: item.size,
                sha256: item.sha256,
                shared,
            }),
            _ => bail!("unknown resource type in directory listing"),
        }
    }
    Ok((item_count, total))
}

impl Disk {
    pub fn connect(expected_login: &str) -> Result<Self> {
        let token = env::var("YANDEX_DISK_TOKEN")
            .map_err(|_| anyhow::anyhow!("YANDEX_DISK_TOKEN is required as UTF-8"))?;
        ensure!(!token.trim().is_empty(), "YANDEX_DISK_TOKEN is empty");
        let mut authorization = HeaderValue::from_str(&format!("OAuth {token}"))
            .context("invalid YANDEX_DISK_TOKEN header")?;
        authorization.set_sensitive(true);
        let http = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(60))
            .build()?;
        let response = send(
            http.get(API)
                .header(AUTHORIZATION, authorization.clone())
                .query(&[("fields", "user.login,total_space,used_space,max_file_size")]),
        )?;
        let info = require_status(response, StatusCode::OK, "account lookup")?
            .json()
            .map_err(|_| anyhow::anyhow!("incomplete Yandex account or quota information"))?;
        let available = check_login_and_quota(&info, expected_login)?;
        Ok(Self {
            http,
            authorization,
            available,
            max_file_size: info.max_file_size,
        })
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
                .get(operation_url(id)?)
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
            .request(method, format!("{API}/resources{endpoint}"))
            .header(AUTHORIZATION, self.authorization.clone())
            .query(&[("path", remote)])
    }

    fn resource(&self, remote: &str) -> Result<Option<Resource>> {
        let path = normalize_disk_path(remote)?;
        let response = send(self.request(Method::GET, "", remote).query(&[(
            "fields",
            "path,type,size,sha256,public_key,public_url,share",
        )]))?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let resource: Resource = require_status(response, StatusCode::OK, "resource lookup")?
            .json()
            .map_err(|_| anyhow::anyhow!("incomplete Yandex resource metadata"))?;
        resource.check_private_path(path)?;
        Ok(Some(resource))
    }

    pub fn list_folder(&self, remote: &str) -> Result<FolderListing> {
        let path = normalize_disk_path(remote)?;
        let canonical_folder = format!("disk:{path}");
        let mut offset = 0u64;
        let mut expected_total = None;
        let mut seen = BTreeSet::new();
        let mut listing = FolderListing::default();
        loop {
            let response = send(
                self.request(Method::GET, "", &canonical_folder).query(&[
                    ("limit", LIST_PAGE_SIZE.to_string()),
                    ("offset", offset.to_string()),
                    ("sort", "name".to_owned()),
                    ("fields", LIST_FIELDS.to_owned()),
                ]),
            )?;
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
            )?;
            offset += item_count;
            if offset == total {
                return Ok(listing);
            }
            ensure!(item_count > 0, "empty nonterminal directory page");
        }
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
        Ok((signed_url(&link.href, upload)?, id))
    }

    fn verify_download(&self, remote: &str, bytes: u64, sha256: &str) -> Result<()> {
        let (mut url, _) = self.transfer_link(remote, false)?;
        for _ in 0..5 {
            let response = send(self.http.get(url).timeout(FILE_TIMEOUT))?;
            if response.status().is_redirection() {
                let location = response
                    .headers()
                    .get(LOCATION)
                    .context("missing Yandex download redirect")?
                    .to_str()?;
                url = signed_url(location, false)?;
                continue;
            }
            let response = require_status(response, StatusCode::OK, "original download")?;
            return digest_stream(response, bytes, sha256)
                .context("Yandex original failed verification");
        }
        bail!("too many Yandex download redirects")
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

    pub fn ensure_folder(&self, remote: &str) -> Result<()> {
        if self.check_folder(remote)? {
            return Ok(());
        }
        let outcome = send(self.request(Method::PUT, "", remote));
        if self.check_folder(remote)? {
            return Ok(());
        }
        let response = outcome?;
        bail!(
            "destination folder check failed after HTTP {}",
            response.status()
        )
    }

    pub fn upload(
        &self,
        source: &Path,
        remote: &str,
        bytes: u64,
        sha256: &str,
        before_put: impl FnOnce(Option<&str>) -> Result<()>,
    ) -> Result<()> {
        if self.check_object(remote, bytes, sha256)? {
            return Ok(());
        }
        self.check_upload_size(bytes)?;
        let mut file = File::open(source).context("cannot open the inventoried source file")?;
        ensure!(file.metadata()?.is_file(), "source is not a regular file");
        digest_stream(&mut file, bytes, sha256).context("source changed since inventory")?;
        file.rewind()?;
        let (url, operation_id) = match self.transfer_link(remote, true) {
            Ok(link) => link,
            // Another writer may already have won the no-overwrite race.
            Err(_) if self.check_object(remote, bytes, sha256)? => return Ok(()),
            Err(error) => return Err(error),
        };
        let put = recorded_upload(
            &self.http,
            url,
            Body::sized(file.take(bytes), bytes),
            operation_id.as_deref(),
            before_put,
        )?;
        await_request_slot()?;
        let outcome = self
            .http
            .execute(put)
            .map_err(reqwest::Error::without_url)
            .map_err(anyhow::Error::from);
        // A timeout or HTTP 202 can follow a completed transfer. Read back the
        // object without repeating the PUT; a later run makes the same check.
        // A signed PUT is never reissued. A provider throttle applies to the
        // subsequent readback (and the other workers), after the durable intent.
        if let Ok(response) = &outcome
            && (response.status() == StatusCode::TOO_MANY_REQUESTS
                || (response.status() == StatusCode::SERVICE_UNAVAILABLE
                    && response.headers().contains_key(RETRY_AFTER)))
        {
            response_cooldown(response, 2)?;
        }
        let status = outcome.as_ref().ok().map(Response::status);
        for delay in [0, 1, 2, 4, 8, 15, 30] {
            if delay != 0 {
                thread::sleep(Duration::from_secs(delay));
            }
            if self.check_object(remote, bytes, sha256)? {
                return Ok(());
            }
            if status.is_some_and(|s| s.is_client_error() && s != StatusCode::CONFLICT) {
                break;
            }
        }
        match outcome {
            Ok(response) => bail!(
                "upload remains unverified after HTTP {}; reconcile the destination before retrying",
                response.status()
            ),
            Err(error) => Err(error
                .context("upload outcome is uncertain; reconcile the destination before retrying")),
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
    fn validates_paginated_directory_listing_and_privacy() {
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
        let (count1, total1) =
            apply_directory_page("/Private", page1, 0, &mut expected_total, &mut seen, &mut listing)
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
                    {"path": "disk:/Private/a.jpg", "type": "file", "size": 42, "sha256": "abc"}
                ]
            }
        }))
        .unwrap();
        let (count2, total2) =
            apply_directory_page("/Private", page2, 1, &mut expected_total, &mut seen, &mut listing)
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
                &mut FolderListing::default()
            )
            .is_err()
        );

        let drifted_total: DirPageResponse = serde_json::from_value(serde_json::json!({
            "path": "disk:/Private",
            "type": "dir",
            "_embedded": {
                "path": "disk:/Private",
                "offset": 1,
                "limit": 200,
                "total": 3,
                "items": []
            }
        }))
        .unwrap();
        assert!(
            apply_directory_page(
                "/Private",
                drifted_total,
                1,
                &mut Some(2),
                &mut BTreeSet::new(),
                &mut FolderListing::default()
            )
            .is_err()
        );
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
            let put = recorded_upload(&client, url.clone(), Body::from("body"), id, |actual| {
                assert_eq!(actual, id);
                observed = true;
                Ok(())
            })
            .unwrap();
            assert!(observed);
            assert_eq!(put.method(), Method::PUT);
            assert!(!put.headers().contains_key(AUTHORIZATION));
        }
        let denied = recorded_upload(&client, url, Body::from("body"), None, |_| {
            bail!("cannot save receipt")
        });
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
    fn checks_account_and_capacity() {
        let info = || DriveInfo {
            user: DiskUser {
                login: "example".into(),
            },
            total_space: 100,
            used_space: 45,
            max_file_size: Some(50),
        };
        assert_eq!(check_login_and_quota(&info(), "example").unwrap(), 55);
        assert!(check_login_and_quota(&info(), "other").is_err());
        assert!(
            check_login_and_quota(
                &DriveInfo {
                    used_space: 105,
                    ..info()
                },
                "example"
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
}
