//! Persisted read offsets for file sources.
//!
//! Files are identified by `(device, inode)` so a rename (log rotation) keeps
//! its offset while a new file at the same path starts from zero. Writes are
//! atomic (temp file + rename) so a crash never leaves a torn checkpoint.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Stable identity of a file across renames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
}

impl FileId {
    #[cfg(unix)]
    pub fn of(meta: &fs::Metadata, _path: &Path) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }

    #[cfg(not(unix))]
    pub fn of(_meta: &fs::Metadata, path: &Path) -> Self {
        Self {
            dev: 0,
            ino: crate::util::fnv1a64(path.to_string_lossy().as_bytes()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileCheckpoint {
    pub dev: u64,
    pub ino: u64,
    pub path: PathBuf,
    pub offset: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct CheckpointFile {
    version: u32,
    files: Vec<FileCheckpoint>,
}

#[derive(Debug)]
pub struct CheckpointStore {
    path: PathBuf,
    offsets: HashMap<FileId, FileCheckpoint>,
}

impl CheckpointStore {
    /// Load `<dir>/<source_id>.json` (missing file = empty store).
    pub fn open(dir: &Path, source_id: &str) -> anyhow::Result<Self> {
        fs::create_dir_all(dir)?;
        let path = dir.join(format!("{source_id}.json"));
        let offsets = match fs::read(&path) {
            Ok(bytes) => {
                let file: CheckpointFile = serde_json::from_slice(&bytes)?;
                file.files
                    .into_iter()
                    .map(|c| {
                        (
                            FileId {
                                dev: c.dev,
                                ino: c.ino,
                            },
                            c,
                        )
                    })
                    .collect()
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self { path, offsets })
    }

    pub fn get(&self, id: &FileId) -> Option<&FileCheckpoint> {
        self.offsets.get(id)
    }

    pub fn set(&mut self, id: FileId, path: &Path, offset: u64) {
        self.offsets.insert(
            id,
            FileCheckpoint {
                dev: id.dev,
                ino: id.ino,
                path: path.to_path_buf(),
                offset,
            },
        );
    }

    pub fn remove(&mut self, id: &FileId) {
        self.offsets.remove(id);
    }

    pub fn len(&self) -> usize {
        self.offsets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.offsets.is_empty()
    }

    /// Atomically persist to disk.
    pub fn persist(&self) -> anyhow::Result<()> {
        let mut files: Vec<FileCheckpoint> = self.offsets.values().cloned().collect();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let body = serde_json::to_vec_pretty(&CheckpointFile { version: 1, files })?;
        let tmp = self.path.with_extension("json.tmp");
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let id = FileId { dev: 1, ino: 42 };
        let mut s = CheckpointStore::open(dir.path(), "app").unwrap();
        assert!(s.is_empty());
        s.set(id, Path::new("/var/log/app.log"), 1234);
        s.persist().unwrap();
        let s2 = CheckpointStore::open(dir.path(), "app").unwrap();
        assert_eq!(s2.get(&id).unwrap().offset, 1234);
        assert_eq!(s2.len(), 1);
    }
}
