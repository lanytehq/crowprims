//! Deterministic filesystem fixtures for session-driver tests.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub struct FixtureHome {
    root: tempfile::TempDir,
}

impl FixtureHome {
    /// Create an empty synthetic home directory.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when a temporary directory cannot be created.
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            root: tempfile::tempdir()?,
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        self.root.path()
    }

    /// Write a fixture file below the synthetic home.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when parent directories or the file cannot be written.
    pub fn write(&self, relative: impl AsRef<Path>, contents: &[u8]) -> io::Result<PathBuf> {
        let path = self.root.path().join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, contents)?;
        Ok(path)
    }
}
