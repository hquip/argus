//! Turning a submission (Git URL, local path, archive, demo) into a directory to scan.

use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_UNPACKED: u64 = 256 * 1024 * 1024;
const MAX_ENTRIES: usize = 20_000;
pub const UNSUPPORTED: &str = "仅支持 .zip、.tar.gz、.tgz、.tar、.jar、.war、.class";
const CLONE_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(rust_embed::RustEmbed)]
#[folder = "$CARGO_MANIFEST_DIR/../../examples/demo-app"]
struct Demo;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// A scratch directory removed on drop.
pub struct Workdir(pub PathBuf);

impl Workdir {
    pub fn create(base: &Path, id: &str) -> io::Result<Workdir> {
        let dir = base.join("work").join(id);
        std::fs::create_dir_all(&dir)?;
        Ok(Workdir(dir))
    }
}

impl Drop for Workdir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Accepts network remotes only; `file://`, `ext::` and option-like values are refused.
pub fn check_git_url(url: &str) -> io::Result<()> {
    let scheme_ok = ["https://", "http://", "ssh://"]
        .iter()
        .any(|p| url.starts_with(p));
    let scp_like = url.starts_with("git@") && url.contains(':');
    if !(scheme_ok || scp_like)
        || url.contains("::")
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(invalid(
            "仅支持 https://、http://、ssh:// 或 git@host:path 形式的仓库地址",
        ));
    }
    argus_engine::airgap::check_url(url)
}

/// The URL without any embedded credentials, safe to store and display.
pub fn redact_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host = authority.rsplit('@').next().unwrap_or(authority);
    format!("{scheme}://{host}{path}")
}

fn git() -> Command {
    let mut command = Command::new("git");
    command
        .args([
            "-c",
            "core.symlinks=false",
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "protocol.file.allow=never",
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // neither a proxy nor a redirect may lead out of the network
    if argus_engine::airgap::enabled() {
        command.args(["-c", "http.proxy=", "-c", "http.followRedirects=false"]);
    }
    command
}

/// Runs git with a time limit; `url` is masked in whatever it reports.
fn run(mut command: Command, url: &str, what: &str) -> io::Result<()> {
    let mut child = command.spawn()?;
    let mut stderr = child.stderr.take();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(s) = stderr.as_mut() {
            let _ = s.read_to_string(&mut text);
        }
        text
    });
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            let message = reader.join().unwrap_or_default();
            if status.success() {
                return Ok(());
            }
            let message = message.replace(url, &redact_url(url));
            return Err(io::Error::other(format!(
                "git {what} 失败：{}",
                message.trim()
            )));
        }
        if started.elapsed() > CLONE_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other(format!("git {what} 超时")));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// `full` keeps the history and all branches, which comparing with another ref needs.
pub fn clone(url: &str, dest: &Path, full: bool) -> io::Result<()> {
    check_git_url(url)?;
    let mut command = git();
    command.args(["clone", "--quiet"]);
    if !full {
        command.args(["--depth", "1", "--single-branch"]);
    }
    command.arg("--").arg(url).arg(dest.join("repo"));
    run(command, url, "clone")
}

/// Switches a fresh clone to another ref or commit of the same remote.
pub fn checkout(url: &str, dest: &Path, reference: &str, full: bool) -> io::Result<()> {
    let safe = !reference.starts_with('-')
        && reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b));
    if !safe {
        return Err(invalid("无效的 Git 引用"));
    }
    check_git_url(url)?;
    let repo = dest.join("repo");
    let mut fetch = git();
    fetch.arg("-C").arg(&repo).args(["fetch", "--quiet"]);
    if !full {
        fetch.args(["--depth", "1"]);
    }
    fetch.args(["origin", reference]);
    run(fetch, url, "fetch")?;
    let mut switch = git();
    switch
        .arg("-C")
        .arg(&repo)
        .args(["checkout", "--quiet", "--detach", "FETCH_HEAD"]);
    run(switch, url, "checkout")
}

pub fn head_commit(repo: &Path) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--verify", "--quiet", "HEAD"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !text.is_empty()).then_some(text)
}

/// Resolves a local path and requires it to sit under one of the allowed roots.
pub fn local_path(value: &str, allowed: &[PathBuf]) -> io::Result<PathBuf> {
    let path = std::fs::canonicalize(value).map_err(|_| invalid("路径不存在"))?;
    if !(path.is_dir() || path.is_file() && argus_engine::jvm::accepts(&path)) {
        return Err(invalid("路径不是目录或 jar/war/class/zip 文件"));
    }
    if !allowed.iter().any(|root| path.starts_with(root)) {
        return Err(invalid(
            "该路径不在允许扫描的目录内（用 --allow-path 添加）",
        ));
    }
    Ok(path)
}

pub fn demo(dest: &Path) -> io::Result<()> {
    for name in Demo::iter() {
        if let Some(file) = Demo::get(&name) {
            let path = dest.join(name.as_ref());
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(path, file.data)?;
        }
    }
    Ok(())
}

/// Entry names that would escape the destination are rejected.
fn safe_join(dest: &Path, name: &Path) -> io::Result<PathBuf> {
    if name
        .components()
        .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(invalid(format!("压缩包包含非法路径：{}", name.display())));
    }
    Ok(dest.join(name))
}

struct Budget {
    bytes: u64,
    entries: usize,
}

impl Budget {
    fn write(&mut self, path: &Path, reader: &mut dyn Read) -> io::Result<()> {
        self.entries += 1;
        if self.entries > MAX_ENTRIES {
            return Err(invalid("压缩包文件数超过上限"));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = std::fs::File::create(path)?;
        // count what is actually inflated, not what the header claims
        let written = io::copy(&mut reader.take(MAX_UNPACKED - self.bytes + 1), &mut file)?;
        self.bytes += written;
        if self.bytes > MAX_UNPACKED {
            return Err(invalid("压缩包解压后超过 256 MB"));
        }
        Ok(())
    }
}

/// Unpacks `.zip`, `.tar.gz`/`.tgz` or `.tar`. Links inside archives are ignored.
/// Java binaries are stored as they are, for the scan to decompile.
pub fn unpack(filename: &str, data: &[u8], dest: &Path) -> io::Result<()> {
    let name = filename.to_lowercase();
    let mut budget = Budget {
        bytes: 0,
        entries: 0,
    };
    if [".jar", ".war", ".class"].iter().any(|e| name.ends_with(e)) {
        let path = safe_join(dest, Path::new(filename))?;
        return budget.write(&path, &mut io::Cursor::new(data));
    }
    if name.ends_with(".zip") {
        let mut zip = zip::ZipArchive::new(io::Cursor::new(data))
            .map_err(|e| invalid(format!("无法读取 zip：{e}")))?;
        for i in 0..zip.len() {
            let mut entry = zip
                .by_index(i)
                .map_err(|e| invalid(format!("无法读取 zip：{e}")))?;
            let is_link = entry.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000);
            if entry.is_dir() || is_link {
                continue;
            }
            let path = safe_join(dest, Path::new(entry.name()))?;
            budget.write(&path, &mut entry)?;
        }
        return Ok(());
    }
    let reader: Box<dyn Read + '_> = if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        Box::new(flate2::read::GzDecoder::new(data))
    } else if name.ends_with(".tar") {
        Box::new(data)
    } else {
        return Err(invalid(UNSUPPORTED));
    };
    let mut archive = tar::Archive::new(reader);
    for entry in archive.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = safe_join(dest, &entry.path()?)?;
        budget.write(&path, &mut entry)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("argus-intake-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn zip_with(name: &str) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(b"x = 1\n").unwrap();
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn unpacks_archives_and_rejects_traversal() {
        let dir = temp("zip");
        unpack("a.zip", &zip_with("src/a.py"), &dir).unwrap();
        assert!(dir.join("src/a.py").is_file());
        for bad in ["../evil.py", "/abs.py", "a/../../evil.py"] {
            assert!(unpack("a.zip", &zip_with(bad), &dir).is_err(), "{bad}");
        }
        assert!(unpack("a.rar", b"", &dir).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn credentials_are_stripped_from_urls() {
        assert_eq!(
            redact_url("https://user:token@host.tld/a/b.git"),
            "https://host.tld/a/b.git"
        );
        assert!(check_git_url("git@github.com:o/r.git").is_ok());
        assert!(check_git_url("file:///tmp/x").is_err());
    }
}
