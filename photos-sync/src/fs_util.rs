// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

pub fn external_path(path: &Path) -> Result<PathBuf> {
    let path = path
        .canonicalize()
        .with_context(|| format!("resolve {}", path.display()))?;
    ensure!(
        !path
            .ancestors()
            .any(|ancestor| ancestor.join(".git").exists()),
        "keep exports and reports outside Git working trees"
    );
    Ok(path)
}

pub fn check_output(path: &Path) -> Result<PathBuf> {
    let name = path.file_name().context("output needs a file name")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let destination = external_path(parent)?.join(name);
    ensure!(!destination.exists(), "choose a new output file");
    Ok(destination)
}

pub fn read_external_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let path = external_path(path)?;
    serde_json::from_reader(BufReader::new(File::open(&path)?))
        .with_context(|| format!("read {}", path.display()))
}

pub fn write_json_once(path: &Path, value: &impl Serialize) -> Result<()> {
    let destination = check_output(path)?;
    let directory = destination
        .parent()
        .context("output needs a parent folder")?;
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    #[cfg(unix)]
    {
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    {
        let mut file = BufWriter::new(temporary.as_file_mut());
        serde_json::to_writer_pretty(&mut file, value)?;
        writeln!(file)?;
        file.flush()?;
    }
    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(&destination)
        .map_err(|error| error.error)?;
    sync_parent_dir(directory);
    Ok(())
}

pub fn write_json_atomic(path: &Path, value: &impl Serialize) -> Result<()> {
    let name = path.file_name().context("output needs a file name")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let destination = external_path(parent)?.join(name);
    let directory = destination
        .parent()
        .context("output needs a parent folder")?;
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    #[cfg(unix)]
    {
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    {
        let mut file = BufWriter::new(temporary.as_file_mut());
        serde_json::to_writer_pretty(&mut file, value)?;
        writeln!(file)?;
        file.flush()?;
    }
    temporary.as_file().sync_all()?;
    temporary
        .persist(&destination)
        .map_err(|error| error.error)?;
    sync_parent_dir(directory);
    Ok(())
}

pub fn write_bytes_idempotent(path: &Path, bytes: &[u8]) -> Result<()> {
    let name = path.file_name().context("output needs a file name")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let destination = external_path(parent)?.join(name);
    if destination.exists() {
        let existing = fs::read(&destination)?;
        ensure!(
            existing == bytes,
            "destination already exists with different bytes: {}",
            destination.display()
        );
        return Ok(());
    }
    let directory = destination
        .parent()
        .context("output needs a parent folder")?;
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    #[cfg(unix)]
    {
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    temporary.as_file_mut().write_all(bytes)?;
    temporary.as_file().sync_all()?;
    match temporary.persist_noclobber(&destination) {
        Ok(_) => {
            sync_parent_dir(directory);
            Ok(())
        }
        Err(err) => {
            let existing = fs::read(&destination).map_err(|_| err.error)?;
            ensure!(
                existing == bytes,
                "destination appeared with different bytes: {}",
                destination.display()
            );
            Ok(())
        }
    }
}

fn sync_parent_dir(dir: &Path) {
    if let Ok(file) = File::open(dir) {
        let _ = file.sync_all();
    }
}

pub fn private_dir(directory: &Path) -> Result<PathBuf> {
    let path = external_path(directory)?;
    let metadata = fs::symlink_metadata(&path)?;
    ensure!(metadata.is_dir(), "state path must be a directory");
    #[cfg(unix)]
    {
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "restrict the private directory to its owner (chmod 700): {}",
            path.display()
        );
        // SAFETY: libc::geteuid() is always safe to call and has no preconditions.
        let uid = unsafe { libc::geteuid() };
        ensure!(
            metadata.uid() == uid,
            "private directory must be owned by current user: {}",
            path.display()
        );
    }
    Ok(path)
}

pub fn ensure_private_dir(directory: &Path) -> Result<PathBuf> {
    if !directory.exists() {
        let parent = directory
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let _ = external_path(parent)?;
        #[cfg(unix)]
        {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(directory)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir(directory)?;
        }
    }
    private_dir(directory)
}

pub fn open_regular_nofollow(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "not a regular file: {}", path.display());
    Ok(file)
}

pub struct DirLock {
    _file: File,
}

pub fn lock_dir(path: &Path, exclusive: bool) -> Result<DirLock> {
    let file = File::open(path).with_context(|| format!("open lock dir {}", path.display()))?;
    #[cfg(unix)]
    {
        let op = if exclusive {
            libc::LOCK_EX | libc::LOCK_NB
        } else {
            libc::LOCK_SH | libc::LOCK_NB
        };
        // SAFETY: `file` owns a valid open directory fd for the duration of the call.
        let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
        ensure!(
            rc == 0,
            "directory is locked by another process: {}",
            path.display()
        );
    }
    Ok(DirLock { _file: file })
}

pub fn hash_file(path: &Path) -> Result<(u64, String)> {
    let mut file = open_regular_nofollow(path)?;
    hash_reader(&mut file)
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hash_reader(reader: &mut impl Read) -> Result<(u64, String)> {
    let mut sha = Sha256::new();
    let mut bytes = 0u64;
    let mut buf = vec![0u8; 512 * 1024];
    loop {
        let count = reader.read(&mut buf)?;
        if count == 0 {
            break;
        }
        bytes += count as u64;
        sha.update(&buf[..count]);
    }
    Ok((bytes, hex_lower(&sha.finalize())))
}

pub fn sha256_bytes(data: &[u8]) -> String {
    hex_lower(&Sha256::digest(data))
}

pub fn valid_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn safe_component(text: &str) -> bool {
    !matches!(text, "" | "." | "..")
        && text.len() <= 240
        && !text.contains(['/', '\\'])
        && !text.chars().any(char::is_control)
}

pub fn remote_root(name: &str) -> Result<String> {
    let trimmed = name.strip_prefix("disk:/").unwrap_or(name);
    ensure!(
        safe_component(trimmed),
        "target root must be one Disk folder name"
    );
    Ok(format!("disk:/{trimmed}"))
}

#[cfg(unix)]
pub fn free_bytes_and_block(path: &Path) -> Result<(u64, u64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes())?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: c_path is NUL-terminated and stat is a valid mutable statvfs struct.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    ensure!(rc == 0, "statvfs failed for {}", path.display());
    let frsize = (stat.f_frsize as u64).max(4096);
    let free = (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64);
    Ok((free, frsize))
}

#[cfg(not(unix))]
pub fn free_bytes_and_block(_path: &Path) -> Result<(u64, u64)> {
    Ok((u64::MAX, 4096))
}
