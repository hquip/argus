//! A local cache of analysis results, addressed by content hash, so that a
//! rescan only repeats the work whose inputs changed.
//!
//! Entries hold fragments of the scanned code, so they are readable by their
//! owner alone. Whoever can write the directory can change scan results.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};
use walkdir::WalkDir;

const MAX_BYTES: u64 = 2 << 30;
const MAX_AGE: Duration = Duration::from_secs(30 * 24 * 3600);

static DISABLED: AtomicBool = AtomicBool::new(false);

/// Turns caching off for the whole process (`--no-cache`).
pub fn disable() {
    DISABLED.store(true, Ordering::Relaxed);
}

/// `$ARGUS_CACHE_DIR`, else `argus` under the user's cache directory; `None`
/// once disabled.
pub fn default_dir() -> Option<PathBuf> {
    if DISABLED.load(Ordering::Relaxed) {
        return None;
    }
    let var = |name| std::env::var_os(name).filter(|v| !v.is_empty());
    if let Some(dir) = var("ARGUS_CACHE_DIR") {
        return Some(dir.into());
    }
    let base = var("XDG_CACHE_HOME")
        .or_else(|| var("LOCALAPPDATA"))
        .map(PathBuf::from)
        .or_else(|| var("HOME").map(|h| PathBuf::from(h).join(".cache")))?;
    Some(base.join("argus"))
}

pub struct Cache {
    dir: PathBuf,
    /// Identifies this build, so that a changed engine reads nothing old.
    build: String,
}

/// The hex SHA-256 of the parts, each delimited by its length.
pub fn digest<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> String {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_le_bytes());
        hash.update(part);
    }
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

impl Cache {
    /// `None` when the directory cannot be used; scans then run uncached.
    pub fn open(dir: &Path) -> Option<Cache> {
        let exe = std::env::current_exe().ok()?.metadata().ok()?;
        let modified = exe.modified().ok()?.duration_since(SystemTime::UNIX_EPOCH);
        let build = format!(
            "{} {} {}",
            env!("CARGO_PKG_VERSION"),
            exe.len(),
            modified.ok()?.as_nanos()
        );
        // a directory of its own, so that pruning never touches other files
        let dir = dir.join("v1");
        private_dir(&dir).ok()?;
        let cache = Cache { dir, build };
        cache.prune(MAX_BYTES, MAX_AGE);
        Some(cache)
    }

    pub fn key<'a>(&'a self, parts: impl IntoIterator<Item = &'a [u8]>) -> String {
        digest(std::iter::once(self.build.as_bytes()).chain(parts))
    }

    fn path(&self, kind: &str, key: &str) -> PathBuf {
        self.dir.join(kind).join(&key[..2]).join(key)
    }

    pub fn get<T: DeserializeOwned>(&self, kind: &str, key: &str) -> Option<T> {
        serde_json::from_slice(&fs::read(self.path(kind, key)).ok()?).ok()
    }

    /// Best effort: a value that cannot be stored is computed again next time.
    pub fn put<T: Serialize>(&self, kind: &str, key: &str, value: &T) {
        let path = self.path(kind, key);
        let Some(parent) = path.parent() else {
            return;
        };
        let Ok(data) = serde_json::to_vec(value) else {
            return;
        };
        // renamed into place, so that a concurrent scan never reads half a file
        let partial = parent.join(format!("{key}.{}.tmp", std::process::id()));
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let written = private_dir(parent)
            .and_then(|()| options.open(&partial))
            .and_then(|mut f| f.write_all(&data))
            .and_then(|()| fs::rename(&partial, &path));
        if written.is_err() {
            let _ = fs::remove_file(&partial);
        }
    }

    /// Drops entries past `age`, then the oldest until `bytes` remain.
    fn prune(&self, bytes: u64, age: Duration) {
        let mut entries: Vec<_> = WalkDir::new(&self.dir)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_file())
            .filter_map(|e| {
                let meta = e.metadata().ok()?;
                Some((meta.modified().ok()?, meta.len(), e.into_path()))
            })
            .collect();
        entries.sort_unstable_by_key(|e| std::cmp::Reverse(e.0));
        let now = SystemTime::now();
        let mut kept = 0;
        for (modified, len, path) in entries {
            kept += len;
            if kept > bytes || now.duration_since(modified).is_ok_and(|d| d > age) {
                let _ = fs::remove_file(path);
            }
        }
    }
}

/// Maps whose keys JSON cannot express, written as lists of pairs.
pub(crate) mod pairs {
    use super::*;

    pub fn serialize<'a, S, M, K, V>(map: &'a M, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        &'a M: IntoIterator<Item = (&'a K, &'a V)>,
        K: Serialize + 'a,
        V: Serialize + 'a,
    {
        serializer.collect_seq(map)
    }

    pub fn deserialize<'de, D, M, K, V>(deserializer: D) -> Result<M, D::Error>
    where
        D: Deserializer<'de>,
        M: FromIterator<(K, V)>,
        K: Deserialize<'de>,
        V: Deserialize<'de>,
    {
        Ok(Vec::<(K, V)>::deserialize(deserializer)?
            .into_iter()
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_reads_and_prunes() {
        let dir = std::env::temp_dir().join(format!("argus-cache-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cache = Cache::open(&dir).unwrap();
        let key = cache.key([b"a".as_slice()]);
        assert_ne!(key, cache.key([b"b".as_slice()]));
        cache.put("k", &key, &vec![1, 2]);
        assert_eq!(cache.get::<Vec<i32>>("k", &key), Some(vec![1, 2]));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(cache.path("k", &key)), 0o600);
            assert_eq!(mode(dir.join("v1")), 0o700);
        }
        fs::write(cache.path("k", &key), "not json").unwrap();
        assert_eq!(cache.get::<Vec<i32>>("k", &key), None);
        fs::write(dir.join("unrelated"), "keep").unwrap();
        cache.prune(0, MAX_AGE);
        assert!(!cache.path("k", &key).exists());
        assert!(dir.join("unrelated").exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
