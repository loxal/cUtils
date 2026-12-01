// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use anyhow::{Context, Result, bail, ensure};
use reqwest::{
    Method, StatusCode, Url,
    blocking::{Body, Client, Request, RequestBuilder, Response},
    header::{AUTHORIZATION, HeaderValue, LOCATION},
    redirect::Policy,
};
use serde::{Deserialize, de::IgnoredAny};
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::File,
    io::{self, Read, Seek},
    path::Path,
    thread,
    time::Duration,
};

const API: &str = "https://cloud-api.yandex.net/v1/disk";
const FILE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

pub struct Disk {
    http: Client,
    authorization: HeaderValue,
    available: u64,
    max_file_size: Option<u64>,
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

fn send(request: RequestBuilder) -> Result<Response> {
    request.send().map_err(|error| error.without_url().into())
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
        let path = remote.strip_prefix("disk:").unwrap_or(remote);
        ensure!(
            path.starts_with('/') && !path[1..].split('/').any(|p| matches!(p, "." | ".." | "")),
            "expected an absolute file or folder path on personal Yandex Disk"
        );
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
        let outcome = self
            .http
            .execute(put)
            .map_err(reqwest::Error::without_url)
            .map_err(anyhow::Error::from);
        // A timeout or HTTP 202 can follow a completed transfer. Read back the
        // object without repeating the PUT; a later run makes the same check.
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
    fn check_private_path(&self, path: &str) -> Result<()> {
        ensure!(
            self.path.strip_prefix("disk:") == Some(path),
            "Yandex returned a different resource path"
        );
        ensure!(
            self.public_url.as_ref().is_none_or(String::is_empty)
                && self.public_key.as_ref().is_none_or(String::is_empty)
                && self.share.is_none(),
            "destination resource is shared"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
