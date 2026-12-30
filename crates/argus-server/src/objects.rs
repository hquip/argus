//! Blobs: source snapshots and queued scan inputs, on disk or in an S3 compatible store.

use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use std::io::{self, Read};
use std::path::PathBuf;
use std::time::Duration;

const SIGNED_FOR: Duration = Duration::from_secs(300);
const MAX_OBJECT: u64 = 300 * 1024 * 1024;

#[derive(Clone)]
pub struct S3Config {
    /// AWS itself when unset.
    pub endpoint: Option<String>,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "S3Config({:?}, {})", self.endpoint, self.bucket)
    }
}

impl S3Config {
    /// `S3_BUCKET` switches object storage on; the other `S3_*` variables describe it.
    pub fn from_env() -> Option<S3Config> {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        Some(S3Config {
            bucket: var("S3_BUCKET")?,
            endpoint: var("S3_ENDPOINT"),
            access_key: var("S3_ACCESS_KEY").unwrap_or_default(),
            secret_key: var("S3_SECRET_KEY").unwrap_or_default(),
            region: var("S3_REGION").unwrap_or_else(|| "us-east-1".into()),
        })
    }
}

pub enum Objects {
    Local(PathBuf),
    S3 {
        bucket: Box<Bucket>,
        credentials: Credentials,
        agent: ureq::Agent,
    },
}

fn failed(what: &str, e: ureq::Error) -> io::Error {
    io::Error::other(match e {
        ureq::Error::Status(code, _) => format!("S3 {what} 失败：HTTP {code}"),
        // the error text would repeat the signed URL
        ureq::Error::Transport(t) => format!("S3 {what} 失败：{}", t.kind()),
    })
}

impl Objects {
    pub fn open(data_dir: &std::path::Path, s3: Option<&S3Config>) -> io::Result<Objects> {
        let Some(config) = s3 else {
            return Ok(Objects::Local(data_dir.join("objects")));
        };
        let endpoint = config
            .endpoint
            .clone()
            .unwrap_or_else(|| format!("https://s3.{}.amazonaws.com", config.region));
        let invalid = |e: String| io::Error::new(io::ErrorKind::InvalidInput, e);
        let bucket = Bucket::new(
            endpoint
                .parse()
                .map_err(|_| invalid("S3_ENDPOINT 无效".into()))?,
            UrlStyle::Path,
            config.bucket.clone(),
            config.region.clone(),
        )
        .map_err(|e| invalid(format!("S3 配置无效：{e}")))?;
        let credentials = Credentials::new(&config.access_key, &config.secret_key);
        argus_engine::airgap::check_url(&endpoint)?;
        let agent = argus_engine::airgap::agent()
            .timeout(Duration::from_secs(120))
            .build();
        // create the bucket on first start; the store may still be coming up
        let mut attempt = 0;
        loop {
            let head = bucket.head_bucket(Some(&credentials)).sign(SIGNED_FOR);
            let outcome = match agent.head(head.as_str()).call() {
                Ok(_) => Ok(()),
                Err(ureq::Error::Status(404, _)) => {
                    let create = bucket.create_bucket(&credentials).sign(SIGNED_FOR);
                    match agent.put(create.as_str()).call() {
                        Ok(_) | Err(ureq::Error::Status(409, _)) => Ok(()),
                        Err(e) => Err(failed("建桶", e)),
                    }
                }
                Err(e) => Err(failed("连接", e)),
            };
            match outcome {
                Ok(()) => break,
                Err(e) if attempt == 30 => return Err(e),
                Err(_) => std::thread::sleep(Duration::from_secs(1)),
            }
            attempt += 1;
        }
        Ok(Objects::S3 {
            bucket: Box::new(bucket),
            credentials,
            agent,
        })
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Objects::Local(_) => "local",
            Objects::S3 { .. } => "s3",
        }
    }

    pub fn put(&self, key: &str, data: &[u8]) -> io::Result<()> {
        match self {
            Objects::Local(dir) => {
                let path = dir.join(key);
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create(true).truncate(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                let part = path.with_extension("part");
                io::Write::write_all(&mut options.open(&part)?, data)?;
                std::fs::rename(part, path)
            }
            Objects::S3 {
                bucket,
                credentials,
                agent,
            } => {
                let url = bucket.put_object(Some(credentials), key).sign(SIGNED_FOR);
                agent
                    .put(url.as_str())
                    .send_bytes(data)
                    .map_err(|e| failed("写入", e))?;
                Ok(())
            }
        }
    }

    pub fn get(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        match self {
            Objects::Local(dir) => match std::fs::read(dir.join(key)) {
                Ok(data) => Ok(Some(data)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            },
            Objects::S3 {
                bucket,
                credentials,
                agent,
            } => {
                let url = bucket.get_object(Some(credentials), key).sign(SIGNED_FOR);
                match agent.get(url.as_str()).call() {
                    Ok(response) => {
                        let mut data = Vec::new();
                        response
                            .into_reader()
                            .take(MAX_OBJECT)
                            .read_to_end(&mut data)?;
                        Ok(Some(data))
                    }
                    Err(ureq::Error::Status(404, _)) => Ok(None),
                    Err(e) => Err(failed("读取", e)),
                }
            }
        }
    }

    pub fn delete(&self, key: &str) -> io::Result<()> {
        match self {
            Objects::Local(dir) => match std::fs::remove_file(dir.join(key)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
            Objects::S3 {
                bucket,
                credentials,
                agent,
            } => {
                let url = bucket
                    .delete_object(Some(credentials), key)
                    .sign(SIGNED_FOR);
                match agent.delete(url.as_str()).call() {
                    Ok(_) | Err(ureq::Error::Status(404, _)) => Ok(()),
                    Err(e) => Err(failed("删除", e)),
                }
            }
        }
    }
}

/// The default tenant keeps the keys from before there were tenants.
fn scoped(tenant: &str, key: String) -> String {
    if tenant == crate::db::DEFAULT_TENANT {
        key
    } else {
        format!("tenants/{tenant}/{key}")
    }
}

pub fn input_key(tenant: &str, scan: &str) -> String {
    scoped(tenant, format!("inputs/{scan}"))
}

pub fn snapshot_key(tenant: &str, scan: &str) -> String {
    scoped(tenant, format!("snapshots/{scan}.tar.gz"))
}

pub fn evidence_key(tenant: &str, project: &str, id: &str) -> String {
    scoped(tenant, format!("evidence/{project}/{id}"))
}

/// A `.tar.gz` of relative paths and their contents.
pub fn pack(files: &[(String, String)]) -> io::Result<Vec<u8>> {
    let mut archive = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    for (path, text) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(text.len() as u64);
        header.set_mode(0o600);
        archive.append_data(&mut header, path, text.as_bytes())?;
    }
    archive.into_inner()?.finish()
}

pub fn unpack_all(data: &[u8]) -> io::Result<Vec<(String, String)>> {
    let mut archive = tar::Archive::new(GzDecoder::new(data));
    let mut files = Vec::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.to_string_lossy().into_owned();
        let mut text = String::new();
        entry.read_to_string(&mut text)?;
        files.push((path, text));
    }
    Ok(files)
}

pub fn read_packed(data: &[u8], wanted: &str) -> io::Result<Option<String>> {
    let mut archive = tar::Archive::new(GzDecoder::new(data));
    for entry in archive.entries()? {
        let mut entry = entry?;
        if entry.path()?.to_str() == Some(wanted) {
            let mut text = String::new();
            entry.read_to_string(&mut text)?;
            return Ok(Some(text));
        }
    }
    Ok(None)
}
