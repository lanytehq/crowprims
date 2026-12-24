//! Directory-bound, zero-disk-write filesystem and `SQLite` admission (`DDR-0004` §4).
//!
//! - The reader creates **zero** files, staging directories, hard links, or
//!   sidecars anywhere on disk, and imposes no `st_nlink == 1` restriction (so
//!   concurrent multi-process readers and user/backup hard-linked store files
//!   work without interference).
//! - On Unix, directory traversal and enumeration execute relative to `OwnedFd`
//!   directory descriptors opened with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
//!   O_NONBLOCK`, counting every non-`.`/`..` directory entry against
//!   `max_entries` before UTF-8 filtering.
//! - On Windows, directory and `SQLite` leaf/sidecar identity & reparse-point
//!   checks use handle-free `fs::symlink_metadata` (`FILE_ATTRIBUTE_REPARSE_POINT`,
//!   file type, creation timestamp) with **no** long-held ancestor handles and
//!   **zero** raw handles of ours on `<db>`, `-wal`, `-shm`, or `-journal`, while
//!   regular JSONL leaf opens open only the single returned `File` via
//!   `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`.
//! - `SQLite` opens route directly through
//!   [`crowprims_store::open_readonly_wal_sqlite_with_timeout`] on the real path
//!   with **zero** raw descriptors of ours on `<db>`, `-wal`, `-shm`, or
//!   `-journal`, memory-only temporary storage (`PRAGMA temp_store = MEMORY`),
//!   and a `progress_handler` VDBE instruction ceiling tied to
//!   `max_source_scan_bytes`. Regular-file opens route through
//!   [`crowprims_store::open_regular_nofollow`]. Mid-open directory or leaf
//!   identity changes return [`TranscriptError::SourceChangedDuringRead`], while
//!   symlinks, reparse points, and non-regular files return
//!   [`TranscriptError::UnsafeSource`].

use crate::{run_post_admit_hook, run_pre_sqlite_open_hook, TranscriptError};
use rusqlite::limits::Limit;
use rusqlite::Connection;
use std::fs::{self, File};
use std::ops::Deref;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub(crate) struct PinnedSqliteConnection {
    conn: Option<Connection>,
    vdbe_steps: Arc<AtomicU64>,
}

impl PinnedSqliteConnection {
    fn new(conn: Connection) -> Self {
        let _ = conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0);
        let _ = conn.set_limit(Limit::SQLITE_LIMIT_WORKER_THREADS, 0);
        let _ = conn.set_limit(Limit::SQLITE_LIMIT_COMPOUND_SELECT, 8);
        let _ = conn.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, 64);
        let _ = conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 65_536);
        Self {
            conn: Some(conn),
            vdbe_steps: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Install a per-request `SQLite` VDBE virtual-machine instruction budget
    /// proportional to `max_source_scan_bytes` so whole-session
    /// `GROUP BY` or `ORDER BY` plans on large unindexed stores abort inside
    /// `SQLite` before performing unbounded in-memory sorting.
    pub(crate) fn install_scan_budget(&mut self, max_source_scan_bytes: usize) {
        let max_vdbe_ops = 8_192_u64
            .saturating_add((max_source_scan_bytes as u64).saturating_mul(4))
            .min(33_554_432);
        self.vdbe_steps.store(0, Ordering::Relaxed);
        let counter = Arc::clone(&self.vdbe_steps);
        if let Some(conn) = self.conn.as_mut() {
            let _ = conn.progress_handler(
                256,
                Some(move || {
                    let prev = counter.fetch_add(256, Ordering::Relaxed);
                    prev.saturating_add(256) > max_vdbe_ops
                }),
            );
        }
    }

    #[cfg(test)]
    pub(crate) fn vdbe_steps_executed(&self) -> u64 {
        self.vdbe_steps.load(Ordering::Relaxed)
    }
}

impl Deref for PinnedSqliteConnection {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        self.conn
            .as_ref()
            .expect("PinnedSqliteConnection holds active Connection until Drop")
    }
}

impl Drop for PinnedSqliteConnection {
    fn drop(&mut self) {
        if let Some(mut conn) = self.conn.take() {
            let _ = conn.progress_handler(0, None::<fn() -> bool>);
            let _ = conn.execute_batch("COMMIT;");
            drop(conn);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirEntryKind {
    Directory,
    RegularFile,
    Other,
}

fn is_windows_reserved_device_stem(segment: &str) -> bool {
    let stem = segment
        .split(['.', ':'])
        .next()
        .unwrap_or(segment)
        .trim_end_matches(' ');
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_single_segment(segment: &str, err_path: &Path) -> Result<(), TranscriptError> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || segment.contains('/')
        || segment.contains('\\')
        || segment.contains('\0')
        || is_windows_reserved_device_stem(segment)
    {
        return Err(TranscriptError::UnsafeSource {
            path: err_path.to_path_buf(),
        });
    }
    Ok(())
}

type SidecarLens = (Option<u64>, Option<u64>, Option<u64>);

const fn is_incomplete_wal_shm_pair(wal_len: Option<u64>, shm_len: Option<u64>) -> bool {
    (matches!(wal_len, Some(n) if n > 0) && shm_len.is_none())
        || (wal_len.is_none() && shm_len.is_some())
}

fn refuse_unrecoverable_readonly_sidecars(
    db_display: &Path,
    wal_len: Option<u64>,
    shm_len: Option<u64>,
    journal_len: Option<u64>,
) -> Result<(), TranscriptError> {
    if wal_len.is_some() && journal_len.is_some() {
        return Err(TranscriptError::UnsafeSource {
            path: db_display.to_path_buf(),
        });
    }
    if journal_len.is_some_and(|n| n > 0) {
        return Err(TranscriptError::Sqlite {
            path: db_display.to_path_buf(),
            source: rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY_RECOVERY),
                Some(
                    "refusing read-only SQLite open with unrecovered non-empty rollback journal"
                        .to_owned(),
                ),
            ),
        });
    }
    if (wal_len.is_some_and(|n| n > 0) && shm_len.is_none())
        || (wal_len.is_none() && shm_len.is_some())
    {
        return Err(TranscriptError::Sqlite {
            path: db_display.to_path_buf(),
            source: rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY_CANTINIT),
                Some(
                    "refusing read-only WAL open with incomplete -wal/-shm sidecar pair (zero-disk-write invariant)"
                        .to_owned(),
                ),
            ),
        });
    }
    Ok(())
}

#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
fn verify_sqlite_not_moved(conn: &Connection, display: &Path) -> Result<(), TranscriptError> {
    #[cfg(unix)]
    {
        let mut has_moved: std::ffi::c_int = 1;
        if conn
            .file_control(
                Some(rusqlite::MAIN_DB),
                rusqlite::FileControl::HasMoved(&mut has_moved),
            )
            .is_err()
            || has_moved != 0
        {
            return Err(TranscriptError::SourceChangedDuringRead {
                path: display.to_path_buf(),
            });
        }
    }
    #[cfg(not(unix))]
    let _ = (conn, display);
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::useless_conversion)]
mod imp {
    use super::{
        fs, is_incomplete_wal_shm_pair, refuse_unrecoverable_readonly_sidecars,
        run_post_admit_hook, run_pre_sqlite_open_hook, validate_single_segment,
        verify_sqlite_not_moved, Arc, Component, DirEntryKind, Duration, File, Path, PathBuf,
        PinnedSqliteConnection, SidecarLens, TranscriptError,
    };
    use rustix::fd::{AsFd, OwnedFd};
    use rustix::fs::{openat, statat, AtFlags, Dir, FileType, Mode, OFlags, CWD};
    use std::os::unix::fs::MetadataExt;

    pub(crate) struct AdmittedDir {
        path: PathBuf,
        root_path: PathBuf,
        fd: OwnedFd,
        dev: u64,
        ino: u64,
        ancestors: Vec<(String, u64, u64)>,
        root_fd: Arc<OwnedFd>,
    }

    fn is_nofollow_errno(err: rustix::io::Errno) -> bool {
        if err == rustix::io::Errno::LOOP || err == rustix::io::Errno::NOTDIR {
            return true;
        }
        #[cfg(target_os = "freebsd")]
        if err == rustix::io::Errno::MLINK {
            return true;
        }
        #[cfg(target_os = "netbsd")]
        if err == rustix::io::Errno::FTYPE {
            return true;
        }
        false
    }

    fn map_rustix_dir_err(err: rustix::io::Errno, path: &Path) -> TranscriptError {
        if is_nofollow_errno(err) {
            TranscriptError::UnsafeSource {
                path: path.to_path_buf(),
            }
        } else {
            TranscriptError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::from_raw_os_error(err.raw_os_error()),
            }
        }
    }

    fn map_rustix_leaf_err(err: rustix::io::Errno, path: &Path) -> TranscriptError {
        if err == rustix::io::Errno::LOOP || err == rustix::io::Errno::ISDIR {
            return TranscriptError::UnsafeSource {
                path: path.to_path_buf(),
            };
        }
        #[cfg(target_os = "freebsd")]
        if err == rustix::io::Errno::MLINK {
            return TranscriptError::UnsafeSource {
                path: path.to_path_buf(),
            };
        }
        #[cfg(target_os = "netbsd")]
        if err == rustix::io::Errno::FTYPE {
            return TranscriptError::UnsafeSource {
                path: path.to_path_buf(),
            };
        }
        TranscriptError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::from_raw_os_error(err.raw_os_error()),
        }
    }

    #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
    fn stat_dev_ino(fd: impl AsFd, path: &Path) -> Result<(u64, u64, FileType), TranscriptError> {
        let st = rustix::fs::fstat(fd).map_err(|e| TranscriptError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::from_raw_os_error(e.raw_os_error()),
        })?;
        let ft = FileType::from_raw_mode(st.st_mode);
        Ok((st.st_dev as u64, st.st_ino as u64, ft))
    }

    fn collect_unix_dir_entries<E, I, F>(
        mut raw_iter: I,
        max_entries: usize,
        dir_path: &Path,
        mut stat_fn: F,
    ) -> Result<(Vec<(String, DirEntryKind)>, usize), TranscriptError>
    where
        E: AsRef<std::ffi::CStr>,
        I: Iterator<Item = Result<E, rustix::io::Errno>>,
        F: FnMut(&std::ffi::CStr) -> Result<FileType, TranscriptError>,
    {
        let mut out = Vec::new();
        let mut visited: usize = 0;
        while visited < max_entries {
            let Some(item_res) = raw_iter.next() else {
                break;
            };
            let entry_holder = item_res.map_err(|e| map_rustix_dir_err(e, dir_path))?;
            let entry_cstr = entry_holder.as_ref();
            let raw_name = entry_cstr.to_bytes();
            if raw_name == b"." || raw_name == b".." {
                continue;
            }
            // Charge every visited directory entry before UTF-8 name
            // filtering so non-UTF-8 entries cannot bypass `max_entries`, and
            // run `SYMLINK_NOFOLLOW` `statat` on the raw `CStr` so even a
            // non-UTF-8 symlink fails closed with `UnsafeSource`.
            visited += 1;
            let ft = stat_fn(entry_cstr)?;
            if ft == FileType::Symlink {
                let lossy = String::from_utf8_lossy(raw_name);
                return Err(TranscriptError::UnsafeSource {
                    path: dir_path.join(lossy.as_ref()),
                });
            }
            let Ok(name) = std::str::from_utf8(raw_name) else {
                continue;
            };
            let kind = if ft == FileType::Directory {
                DirEntryKind::Directory
            } else if ft == FileType::RegularFile {
                DirEntryKind::RegularFile
            } else {
                DirEntryKind::Other
            };
            out.push((name.to_owned(), kind));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok((out, visited))
    }

    #[cfg(test)]
    pub(super) fn collect_unix_dir_entries_for_test<E, I, F>(
        raw_iter: I,
        max_entries: usize,
        dir_path: &Path,
        stat_fn: F,
    ) -> Result<(Vec<(String, DirEntryKind)>, usize), TranscriptError>
    where
        E: AsRef<std::ffi::CStr>,
        I: Iterator<Item = Result<E, rustix::io::Errno>>,
        F: FnMut(&std::ffi::CStr) -> Result<FileType, TranscriptError>,
    {
        collect_unix_dir_entries(raw_iter, max_entries, dir_path, stat_fn)
    }

    impl AdmittedDir {
        #[allow(clippy::too_many_lines)]
        pub(crate) fn open_root(
            root: &Path,
            enforce_full_prefix: bool,
        ) -> Result<Self, TranscriptError> {
            if enforce_full_prefix {
                let mut comps = root.components();
                let (mut cur_fd, mut cur_path) = match comps.next() {
                    Some(Component::RootDir) => {
                        let fd = openat(
                            CWD,
                            "/",
                            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NONBLOCK,
                            Mode::empty(),
                        )
                        .map_err(|e| map_rustix_dir_err(e, Path::new("/")))?;
                        (fd, PathBuf::from("/"))
                    }
                    Some(Component::CurDir) => {
                        let fd = openat(
                            CWD,
                            ".",
                            OFlags::RDONLY
                                | OFlags::DIRECTORY
                                | OFlags::NOFOLLOW
                                | OFlags::NONBLOCK,
                            Mode::empty(),
                        )
                        .map_err(|e| map_rustix_dir_err(e, Path::new(".")))?;
                        (fd, PathBuf::from("."))
                    }
                    Some(Component::Normal(seg)) => {
                        let Some(seg_str) = seg.to_str() else {
                            return Err(TranscriptError::UnsafeSource {
                                path: root.to_path_buf(),
                            });
                        };
                        let p = PathBuf::from(seg);
                        validate_single_segment(seg_str, &p)?;
                        let fd = openat(
                            CWD,
                            seg_str,
                            OFlags::RDONLY
                                | OFlags::DIRECTORY
                                | OFlags::NOFOLLOW
                                | OFlags::NONBLOCK,
                            Mode::empty(),
                        )
                        .map_err(|e| map_rustix_dir_err(e, &p))?;
                        (fd, p)
                    }
                    _ => {
                        return Err(TranscriptError::UnsafeSource {
                            path: root.to_path_buf(),
                        });
                    }
                };
                for comp in comps {
                    match comp {
                        Component::CurDir => {}
                        Component::Normal(seg) => {
                            cur_path.push(seg);
                            let Some(seg_str) = seg.to_str() else {
                                return Err(TranscriptError::UnsafeSource { path: cur_path });
                            };
                            validate_single_segment(seg_str, &cur_path)?;
                            let st = statat(&cur_fd, seg_str, AtFlags::SYMLINK_NOFOLLOW)
                                .map_err(|e| map_rustix_leaf_err(e, &cur_path))?;
                            if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
                                return Err(TranscriptError::UnsafeSource { path: cur_path });
                            }
                            cur_fd = openat(
                                &cur_fd,
                                seg_str,
                                OFlags::RDONLY
                                    | OFlags::DIRECTORY
                                    | OFlags::NOFOLLOW
                                    | OFlags::NONBLOCK,
                                Mode::empty(),
                            )
                            .map_err(|e| map_rustix_dir_err(e, &cur_path))?;
                        }
                        _ => {
                            return Err(TranscriptError::UnsafeSource {
                                path: root.to_path_buf(),
                            });
                        }
                    }
                }
                let (dev, ino, ft) = stat_dev_ino(&cur_fd, &cur_path)?;
                if ft != FileType::Directory {
                    return Err(TranscriptError::UnsafeSource { path: cur_path });
                }
                let root_clone = cur_fd.try_clone().map_err(|source| TranscriptError::Io {
                    path: cur_path.clone(),
                    source,
                })?;
                Ok(Self {
                    root_path: cur_path.clone(),
                    path: cur_path,
                    fd: cur_fd,
                    dev,
                    ino,
                    ancestors: Vec::new(),
                    root_fd: Arc::new(root_clone),
                })
            } else {
                let fd = openat(
                    CWD,
                    root,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                    Mode::empty(),
                )
                .map_err(|e| map_rustix_dir_err(e, root))?;
                let (dev, ino, ft) = stat_dev_ino(&fd, root)?;
                if ft != FileType::Directory {
                    return Err(TranscriptError::UnsafeSource {
                        path: root.to_path_buf(),
                    });
                }
                let root_clone = fd.try_clone().map_err(|source| TranscriptError::Io {
                    path: root.to_path_buf(),
                    source,
                })?;
                Ok(Self {
                    path: root.to_path_buf(),
                    root_path: root.to_path_buf(),
                    fd,
                    dev,
                    ino,
                    ancestors: Vec::new(),
                    root_fd: Arc::new(root_clone),
                })
            }
        }

        pub(crate) fn path(&self) -> &Path {
            &self.path
        }

        pub(crate) fn open_relative_dir(&self, rel: &Path) -> Result<Self, TranscriptError> {
            let mut cur_fd = self.fd.try_clone().map_err(|source| TranscriptError::Io {
                path: self.path.clone(),
                source,
            })?;
            let mut cur_path = self.path.clone();
            let mut cur_dev = self.dev;
            let mut cur_ino = self.ino;
            let mut ancestors = self.ancestors.clone();

            for comp in rel.components() {
                match comp {
                    Component::CurDir => {}
                    Component::Normal(seg) => {
                        cur_path.push(seg);
                        let Some(seg_str) = seg.to_str() else {
                            return Err(TranscriptError::UnsafeSource { path: cur_path });
                        };
                        validate_single_segment(seg_str, &cur_path)?;
                        let st = statat(&cur_fd, seg_str, AtFlags::SYMLINK_NOFOLLOW)
                            .map_err(|e| map_rustix_leaf_err(e, &cur_path))?;
                        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
                            return Err(TranscriptError::UnsafeSource { path: cur_path });
                        }
                        let next_fd = openat(
                            &cur_fd,
                            seg_str,
                            OFlags::RDONLY
                                | OFlags::DIRECTORY
                                | OFlags::NOFOLLOW
                                | OFlags::NONBLOCK,
                            Mode::empty(),
                        )
                        .map_err(|e| map_rustix_dir_err(e, &cur_path))?;
                        let (dev, ino, ft) = stat_dev_ino(&next_fd, &cur_path)?;
                        if ft != FileType::Directory {
                            return Err(TranscriptError::UnsafeSource { path: cur_path });
                        }
                        ancestors.push((seg_str.to_owned(), dev, ino));
                        cur_fd = next_fd;
                        cur_dev = dev;
                        cur_ino = ino;
                    }
                    _ => {
                        return Err(TranscriptError::UnsafeSource {
                            path: self.path.join(rel),
                        });
                    }
                }
            }

            Ok(Self {
                path: cur_path,
                root_path: self.root_path.clone(),
                fd: cur_fd,
                dev: cur_dev,
                ino: cur_ino,
                ancestors,
                root_fd: Arc::clone(&self.root_fd),
            })
        }

        fn verify_chain_still_attached(&self) -> Result<(), TranscriptError> {
            let root_meta = fs::symlink_metadata(&self.root_path).map_err(|source| {
                if source.kind() == std::io::ErrorKind::NotFound {
                    TranscriptError::SourceChangedDuringRead {
                        path: self.path.clone(),
                    }
                } else {
                    TranscriptError::Io {
                        path: self.path.clone(),
                        source,
                    }
                }
            })?;
            if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
                return Err(TranscriptError::UnsafeSource {
                    path: self.path.clone(),
                });
            }
            let (root_dev, root_ino, _) = stat_dev_ino(&self.root_fd, &self.path)?;
            if (root_meta.dev(), root_meta.ino()) != (root_dev, root_ino) {
                return Err(TranscriptError::SourceChangedDuringRead {
                    path: self.path.clone(),
                });
            }

            let mut probe_fd = self
                .root_fd
                .try_clone()
                .map_err(|source| TranscriptError::Io {
                    path: self.path.clone(),
                    source,
                })?;
            for (seg, expected_dev, expected_ino) in &self.ancestors {
                let st =
                    statat(&probe_fd, seg.as_str(), AtFlags::SYMLINK_NOFOLLOW).map_err(|err| {
                        if err == rustix::io::Errno::NOENT {
                            TranscriptError::SourceChangedDuringRead {
                                path: self.path.clone(),
                            }
                        } else if is_nofollow_errno(err) {
                            TranscriptError::UnsafeSource {
                                path: self.path.clone(),
                            }
                        } else {
                            TranscriptError::Io {
                                path: self.path.clone(),
                                source: std::io::Error::from_raw_os_error(err.raw_os_error()),
                            }
                        }
                    })?;
                if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
                    return Err(TranscriptError::UnsafeSource {
                        path: self.path.clone(),
                    });
                }
                let next = openat(
                    &probe_fd,
                    seg.as_str(),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                    Mode::empty(),
                )
                .map_err(|err| {
                    if err == rustix::io::Errno::NOENT {
                        TranscriptError::SourceChangedDuringRead {
                            path: self.path.clone(),
                        }
                    } else if is_nofollow_errno(err) {
                        TranscriptError::UnsafeSource {
                            path: self.path.clone(),
                        }
                    } else {
                        TranscriptError::Io {
                            path: self.path.clone(),
                            source: std::io::Error::from_raw_os_error(err.raw_os_error()),
                        }
                    }
                })?;
                let (dev, ino, ft) = stat_dev_ino(&next, &self.path)?;
                if ft != FileType::Directory {
                    return Err(TranscriptError::UnsafeSource {
                        path: self.path.clone(),
                    });
                }
                if dev != *expected_dev || ino != *expected_ino {
                    return Err(TranscriptError::SourceChangedDuringRead {
                        path: self.path.clone(),
                    });
                }
                probe_fd = next;
            }
            Ok(())
        }

        pub(crate) fn read_entries(
            &self,
            max_entries: usize,
        ) -> Result<Vec<(String, DirEntryKind)>, TranscriptError> {
            self.read_entries_with_visited(max_entries)
                .map(|(entries, _)| entries)
        }

        pub(crate) fn read_entries_with_visited(
            &self,
            max_entries: usize,
        ) -> Result<(Vec<(String, DirEntryKind)>, usize), TranscriptError> {
            if max_entries == 0 {
                return Ok((Vec::new(), 0));
            }
            let dup = self.fd.try_clone().map_err(|source| TranscriptError::Io {
                path: self.path.clone(),
                source,
            })?;
            let mut dir = Dir::read_from(dup).map_err(|e| map_rustix_dir_err(e, &self.path))?;
            let raw_iter = std::iter::from_fn(|| {
                dir.next()
                    .map(|res| res.map(|entry| entry.file_name().to_owned()))
            });
            collect_unix_dir_entries(raw_iter, max_entries, &self.path, |entry_cstr| {
                let st = statat(&self.fd, entry_cstr, AtFlags::SYMLINK_NOFOLLOW).map_err(|e| {
                    let lossy = String::from_utf8_lossy(entry_cstr.to_bytes());
                    map_rustix_leaf_err(e, &self.path.join(lossy.as_ref()))
                })?;
                Ok(FileType::from_raw_mode(st.st_mode))
            })
        }

        pub(crate) fn check_optional_regular_leaf(
            &self,
            leaf_name: &str,
        ) -> Result<bool, TranscriptError> {
            let display = self.path.join(leaf_name);
            validate_single_segment(leaf_name, &display)?;
            match statat(&self.fd, leaf_name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile {
                        Ok(true)
                    } else {
                        Err(TranscriptError::UnsafeSource { path: display })
                    }
                }
                Err(rustix::io::Errno::NOENT) => Ok(false),
                Err(e) => Err(map_rustix_leaf_err(e, &display)),
            }
        }

        pub(crate) fn classify_child(
            &self,
            name: &str,
        ) -> Result<Option<DirEntryKind>, TranscriptError> {
            let display = self.path.join(name);
            validate_single_segment(name, &display)?;
            match statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    let ft = FileType::from_raw_mode(st.st_mode);
                    if ft == FileType::Directory {
                        Ok(Some(DirEntryKind::Directory))
                    } else if ft == FileType::RegularFile {
                        Ok(Some(DirEntryKind::RegularFile))
                    } else {
                        Err(TranscriptError::UnsafeSource { path: display })
                    }
                }
                Err(rustix::io::Errno::NOENT) => Ok(None),
                Err(e) => Err(map_rustix_leaf_err(e, &display)),
            }
        }

        pub(crate) fn leaf_modified_time(&self, leaf_name: &str) -> Option<std::time::SystemTime> {
            let display = self.path.join(leaf_name);
            validate_single_segment(leaf_name, &display).ok()?;
            let st = statat(&self.fd, leaf_name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                return None;
            }
            let secs = u64::try_from(st.st_mtime).ok()?;
            let nsecs = u32::try_from(st.st_mtime_nsec).unwrap_or(0);
            std::time::UNIX_EPOCH.checked_add(Duration::new(secs, nsecs))
        }

        #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
        pub(crate) fn open_regular_leaf(&self, leaf_name: &str) -> Result<File, TranscriptError> {
            let display = self.path.join(leaf_name);
            validate_single_segment(leaf_name, &display)?;
            run_post_admit_hook(&display);
            self.verify_chain_still_attached()?;

            let pre_st = statat(&self.fd, leaf_name, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|e| map_rustix_leaf_err(e, &display))?;
            if FileType::from_raw_mode(pre_st.st_mode) != FileType::RegularFile {
                return Err(TranscriptError::UnsafeSource { path: display });
            }
            let expected_id = (pre_st.st_dev as u64, pre_st.st_ino as u64);

            let file =
                crowprims_store::open_regular_nofollow(&display).map_err(|err| match err {
                    crowprims_store::StoreError::Io { source, .. }
                        if source.kind() == std::io::ErrorKind::NotFound =>
                    {
                        TranscriptError::SourceChangedDuringRead {
                            path: display.clone(),
                        }
                    }
                    other => TranscriptError::from(other),
                })?;
            let (dev, ino, ft) = stat_dev_ino(&file, &display)?;
            if ft != FileType::RegularFile {
                return Err(TranscriptError::UnsafeSource { path: display });
            }
            if (dev, ino) != expected_id {
                return Err(TranscriptError::SourceChangedDuringRead { path: display });
            }
            self.verify_chain_still_attached()?;
            Ok(file)
        }

        #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
        fn verify_optional_sidecar_statat_len(
            &self,
            sidecar_name: &str,
        ) -> Result<Option<u64>, TranscriptError> {
            let sidecar_display = self.path.join(sidecar_name);
            match statat(&self.fd, sidecar_name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile {
                        Ok(Some(st.st_size as u64))
                    } else {
                        Err(TranscriptError::UnsafeSource {
                            path: sidecar_display,
                        })
                    }
                }
                Err(rustix::io::Errno::NOENT) => Ok(None),
                Err(e) => Err(map_rustix_leaf_err(e, &sidecar_display)),
            }
        }

        /// Open a `SQLite` database strictly read-only via
        /// [`crowprims_store::open_readonly_wal_sqlite_with_timeout`] (`250 ms`
        /// live-WAL busy timeout) with **zero** raw descriptors of ours on
        /// `<db>`, `-wal`, `-shm`, or `-journal` and **zero** files created on
        /// disk (`DDR-0004` §4).
        #[allow(
            clippy::cast_sign_loss,
            clippy::too_many_lines,
            clippy::unnecessary_cast
        )]
        pub(crate) fn open_sqlite_leaf_250ms(
            &self,
            db_name: &str,
        ) -> Result<PinnedSqliteConnection, TranscriptError> {
            let display = self.path.join(db_name);
            validate_single_segment(db_name, &display)?;
            run_post_admit_hook(&display);
            self.verify_chain_still_attached()?;

            let pre_st = statat(&self.fd, db_name, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|e| map_rustix_leaf_err(e, &display))?;
            if FileType::from_raw_mode(pre_st.st_mode) != FileType::RegularFile {
                return Err(TranscriptError::UnsafeSource { path: display });
            }
            let expected_id = (pre_st.st_dev as u64, pre_st.st_ino as u64);

            let wal_name = format!("{db_name}-wal");
            let shm_name = format!("{db_name}-shm");
            let journal_name = format!("{db_name}-journal");

            for attempt in 0..=1_u8 {
                if attempt > 0 {
                    self.verify_chain_still_attached()?;
                    let retry_st =
                        statat(&self.fd, db_name, AtFlags::SYMLINK_NOFOLLOW).map_err(|err| {
                            if err == rustix::io::Errno::NOENT {
                                TranscriptError::SourceChangedDuringRead {
                                    path: display.clone(),
                                }
                            } else {
                                map_rustix_leaf_err(err, &display)
                            }
                        })?;
                    if FileType::from_raw_mode(retry_st.st_mode) != FileType::RegularFile {
                        return Err(TranscriptError::UnsafeSource { path: display });
                    }
                    if (retry_st.st_dev as u64, retry_st.st_ino as u64) != expected_id {
                        return Err(TranscriptError::SourceChangedDuringRead { path: display });
                    }
                }

                let wal_len = self.verify_optional_sidecar_statat_len(&wal_name)?;
                let shm_len = self.verify_optional_sidecar_statat_len(&shm_name)?;
                let journal_len = self.verify_optional_sidecar_statat_len(&journal_name)?;
                if attempt == 0
                    && !(wal_len.is_some() && journal_len.is_some())
                    && matches!(journal_len, None | Some(0))
                    && is_incomplete_wal_shm_pair(wal_len, shm_len)
                {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                refuse_unrecoverable_readonly_sidecars(&display, wal_len, shm_len, journal_len)?;

                let pre_path_meta = fs::symlink_metadata(&display).map_err(|source| {
                    if source.kind() == std::io::ErrorKind::NotFound {
                        TranscriptError::SourceChangedDuringRead {
                            path: display.clone(),
                        }
                    } else {
                        TranscriptError::Io {
                            path: display.clone(),
                            source,
                        }
                    }
                })?;
                if pre_path_meta.file_type().is_symlink() || !pre_path_meta.is_file() {
                    return Err(TranscriptError::UnsafeSource { path: display });
                }
                if (pre_path_meta.dev(), pre_path_meta.ino()) != expected_id {
                    return Err(TranscriptError::SourceChangedDuringRead { path: display });
                }

                run_pre_sqlite_open_hook(&display);

                let connection =
                    match crowprims_store::open_readonly_wal_sqlite_with_timeout_no_retry(
                        &display,
                        Some(Duration::from_millis(250)),
                    ) {
                        Ok(conn) => conn,
                        Err(crowprims_store::StoreError::Io { source, .. })
                            if source.kind() == std::io::ErrorKind::NotFound =>
                        {
                            return Err(TranscriptError::SourceChangedDuringRead { path: display });
                        }
                        Err(store_err)
                            if attempt == 0
                                && crate::fs_pinned::is_retryable_store_open_error(&store_err) =>
                        {
                            self.verify_chain_still_attached()?;
                            let err_st = statat(&self.fd, db_name, AtFlags::SYMLINK_NOFOLLOW)
                                .map_err(|e| {
                                    if e == rustix::io::Errno::NOENT {
                                        TranscriptError::SourceChangedDuringRead {
                                            path: display.clone(),
                                        }
                                    } else {
                                        map_rustix_leaf_err(e, &display)
                                    }
                                })?;
                            if FileType::from_raw_mode(err_st.st_mode) != FileType::RegularFile {
                                return Err(TranscriptError::UnsafeSource { path: display });
                            }
                            if (err_st.st_dev as u64, err_st.st_ino as u64) != expected_id {
                                return Err(TranscriptError::SourceChangedDuringRead {
                                    path: display,
                                });
                            }
                            let ew = self.verify_optional_sidecar_statat_len(&wal_name)?;
                            let es = self.verify_optional_sidecar_statat_len(&shm_name)?;
                            let ej = self.verify_optional_sidecar_statat_len(&journal_name)?;
                            if ew.is_some() && ej.is_some() {
                                return Err(TranscriptError::UnsafeSource { path: display });
                            }
                            let transitioned = matches!(ej, None | Some(0))
                                && (matches!(
                                    store_err,
                                    crowprims_store::StoreError::SourceChangedDuringRead { .. }
                                ) || (shm_len.is_some() && (es.is_none() || ew.is_none()))
                                    || (shm_len.is_none() && es.is_some())
                                    || is_incomplete_wal_shm_pair(ew, es));
                            if transitioned {
                                std::thread::sleep(Duration::from_millis(10));
                                continue;
                            }
                            return Err(TranscriptError::from(store_err));
                        }
                        Err(other) => return Err(TranscriptError::from(other)),
                    };

                let identity_res = (|| -> Result<(), TranscriptError> {
                    self.verify_chain_still_attached()?;
                    let post_st =
                        statat(&self.fd, db_name, AtFlags::SYMLINK_NOFOLLOW).map_err(|err| {
                            if err == rustix::io::Errno::NOENT {
                                TranscriptError::SourceChangedDuringRead {
                                    path: display.clone(),
                                }
                            } else {
                                map_rustix_leaf_err(err, &display)
                            }
                        })?;
                    if FileType::from_raw_mode(post_st.st_mode) != FileType::RegularFile {
                        return Err(TranscriptError::UnsafeSource {
                            path: display.clone(),
                        });
                    }
                    if (post_st.st_dev as u64, post_st.st_ino as u64) != expected_id {
                        return Err(TranscriptError::SourceChangedDuringRead {
                            path: display.clone(),
                        });
                    }
                    verify_sqlite_not_moved(&connection, &display)?;

                    if let Some(conn_path) = connection.path().filter(|p| !p.is_empty()) {
                        let conn_meta = fs::symlink_metadata(conn_path).map_err(|_| {
                            TranscriptError::SourceChangedDuringRead {
                                path: display.clone(),
                            }
                        })?;
                        if conn_meta.file_type().is_symlink() || !conn_meta.is_file() {
                            return Err(TranscriptError::UnsafeSource {
                                path: display.clone(),
                            });
                        }
                        if (conn_meta.dev(), conn_meta.ino()) != expected_id {
                            return Err(TranscriptError::SourceChangedDuringRead {
                                path: display.clone(),
                            });
                        }
                    }
                    Ok(())
                })();
                if let Err(err) = identity_res {
                    let _ = connection.execute_batch("COMMIT;");
                    drop(connection);
                    return Err(err);
                }

                let sidecar_res = (|| -> Result<SidecarLens, TranscriptError> {
                    let pw = self.verify_optional_sidecar_statat_len(&wal_name)?;
                    let ps = self.verify_optional_sidecar_statat_len(&shm_name)?;
                    let pj = self.verify_optional_sidecar_statat_len(&journal_name)?;
                    Ok((pw, ps, pj))
                })();
                let (post_wal, post_shm, post_journal) = match sidecar_res {
                    Ok(t) => t,
                    Err(err) => {
                        let _ = connection.execute_batch("COMMIT;");
                        drop(connection);
                        return Err(err);
                    }
                };
                if post_wal.is_some() && post_journal.is_some() {
                    let _ = connection.execute_batch("COMMIT;");
                    drop(connection);
                    return Err(TranscriptError::UnsafeSource { path: display });
                }
                if post_journal.is_some_and(|n| n > 0) {
                    let _ = connection.execute_batch("COMMIT;");
                    drop(connection);
                    return Err(TranscriptError::SourceChangedDuringRead { path: display });
                }
                let sidecar_transitioned = (shm_len.is_some()
                    && (post_shm.is_none() || post_wal.is_none()))
                    || (shm_len.is_none() && post_shm.is_some())
                    || is_incomplete_wal_shm_pair(post_wal, post_shm);
                if sidecar_transitioned {
                    let _ = connection.execute_batch("COMMIT;");
                    drop(connection);
                    if attempt == 0 {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    return Err(TranscriptError::SourceChangedDuringRead { path: display });
                }

                return Ok(PinnedSqliteConnection::new(connection));
            }

            Err(TranscriptError::SourceChangedDuringRead { path: display })
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use super::{
        fs, is_incomplete_wal_shm_pair, refuse_unrecoverable_readonly_sidecars,
        run_post_admit_hook, run_pre_sqlite_open_hook, validate_single_segment,
        verify_sqlite_not_moved, Component, DirEntryKind, Duration, File, Path, PathBuf,
        PinnedSqliteConnection, SidecarLens, TranscriptError,
    };

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct NonUnixIdentity {
        is_dir: bool,
        #[cfg(windows)]
        creation_time: u64,
        #[cfg(not(windows))]
        created: Option<std::time::SystemTime>,
    }

    /// Directory handle abstraction on non-Unix platforms with **zero** raw
    /// handles opened during directory traversal or `SQLite` admission
    /// (`DDR-0004` §4): pre- and post-open metadata checks use handle-free
    /// `fs::symlink_metadata`, and regular JSONL opens open only the single
    /// returned `File` with `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`.
    pub(crate) struct AdmittedDir {
        path: PathBuf,
        chain: Vec<(PathBuf, NonUnixIdentity)>,
    }

    fn identity_from_metadata(meta: &fs::Metadata) -> NonUnixIdentity {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            NonUnixIdentity {
                is_dir: meta.is_dir(),
                creation_time: meta.creation_time(),
            }
        }
        #[cfg(not(windows))]
        {
            NonUnixIdentity {
                is_dir: meta.is_dir(),
                created: meta.created().ok(),
            }
        }
    }

    fn stat_dir_identity_nofollow(
        path: &Path,
        missing_as_changed: bool,
    ) -> Result<NonUnixIdentity, TranscriptError> {
        let meta = fs::symlink_metadata(path).map_err(|source| {
            if missing_as_changed && source.kind() == std::io::ErrorKind::NotFound {
                TranscriptError::SourceChangedDuringRead {
                    path: path.to_path_buf(),
                }
            } else {
                TranscriptError::Io {
                    path: path.to_path_buf(),
                    source,
                }
            }
        })?;
        if crowprims_store::is_symlink_or_reparse_point(&meta) || !meta.is_dir() {
            return Err(TranscriptError::UnsafeSource {
                path: path.to_path_buf(),
            });
        }
        Ok(identity_from_metadata(&meta))
    }

    fn stat_regular_identity_nofollow(
        path: &Path,
        missing_as_changed: bool,
    ) -> Result<NonUnixIdentity, TranscriptError> {
        let meta = fs::symlink_metadata(path).map_err(|source| {
            if missing_as_changed && source.kind() == std::io::ErrorKind::NotFound {
                TranscriptError::SourceChangedDuringRead {
                    path: path.to_path_buf(),
                }
            } else {
                TranscriptError::Io {
                    path: path.to_path_buf(),
                    source,
                }
            }
        })?;
        if crowprims_store::is_symlink_or_reparse_point(&meta) || !meta.is_file() {
            return Err(TranscriptError::UnsafeSource {
                path: path.to_path_buf(),
            });
        }
        Ok(identity_from_metadata(&meta))
    }

    fn stat_optional_sidecar_nofollow_len(path: &Path) -> Result<Option<u64>, TranscriptError> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if crowprims_store::is_symlink_or_reparse_point(&meta) || !meta.is_file() {
                    Err(TranscriptError::UnsafeSource {
                        path: path.to_path_buf(),
                    })
                } else {
                    Ok(Some(meta.len()))
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(TranscriptError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    impl AdmittedDir {
        pub(crate) fn open_root(
            root: &Path,
            enforce_full_prefix: bool,
        ) -> Result<Self, TranscriptError> {
            if enforce_full_prefix {
                if crowprims_store::path_has_symlink(root) {
                    return Err(TranscriptError::UnsafeSource {
                        path: root.to_path_buf(),
                    });
                }
                let mut cur_path = PathBuf::new();
                let mut chain = Vec::new();
                for comp in root.components() {
                    match comp {
                        Component::Prefix(p) => cur_path.push(p.as_os_str()),
                        Component::RootDir => cur_path.push(comp.as_os_str()),
                        Component::CurDir => {
                            if cur_path.as_os_str().is_empty() {
                                cur_path.push(".");
                                let id = stat_dir_identity_nofollow(&cur_path, false)?;
                                chain.push((cur_path.clone(), id));
                            }
                        }
                        Component::Normal(seg) => {
                            cur_path.push(seg);
                            let id = stat_dir_identity_nofollow(&cur_path, false)?;
                            chain.push((cur_path.clone(), id));
                        }
                        Component::ParentDir => {
                            return Err(TranscriptError::UnsafeSource {
                                path: root.to_path_buf(),
                            });
                        }
                    }
                }
                if chain.is_empty() {
                    let id = stat_dir_identity_nofollow(root, false)?;
                    chain.push((root.to_path_buf(), id));
                }
                Ok(Self {
                    path: root.to_path_buf(),
                    chain,
                })
            } else {
                let id = stat_dir_identity_nofollow(root, false)?;
                Ok(Self {
                    path: root.to_path_buf(),
                    chain: vec![(root.to_path_buf(), id)],
                })
            }
        }

        pub(crate) fn path(&self) -> &Path {
            &self.path
        }

        pub(crate) fn open_relative_dir(&self, rel: &Path) -> Result<Self, TranscriptError> {
            self.verify_chain_unchanged()?;
            let mut cur_path = self.path.clone();
            let mut chain = self.chain.clone();
            for comp in rel.components() {
                match comp {
                    Component::CurDir => {}
                    Component::Normal(seg) => {
                        cur_path.push(seg);
                        let Some(seg_str) = seg.to_str() else {
                            return Err(TranscriptError::UnsafeSource { path: cur_path });
                        };
                        validate_single_segment(seg_str, &cur_path)?;
                        let id = stat_dir_identity_nofollow(&cur_path, false)?;
                        chain.push((cur_path.clone(), id));
                    }
                    _ => {
                        return Err(TranscriptError::UnsafeSource {
                            path: self.path.join(rel),
                        });
                    }
                }
            }
            Ok(Self {
                path: cur_path,
                chain,
            })
        }

        fn verify_chain_unchanged(&self) -> Result<(), TranscriptError> {
            for (dir_path, expected_id) in &self.chain {
                let cur_id = stat_dir_identity_nofollow(dir_path, true)?;
                if cur_id != *expected_id {
                    return Err(TranscriptError::SourceChangedDuringRead {
                        path: self.path.clone(),
                    });
                }
            }
            Ok(())
        }

        pub(crate) fn read_entries(
            &self,
            max_entries: usize,
        ) -> Result<Vec<(String, DirEntryKind)>, TranscriptError> {
            self.read_entries_with_visited(max_entries)
                .map(|(entries, _)| entries)
        }

        pub(crate) fn read_entries_with_visited(
            &self,
            max_entries: usize,
        ) -> Result<(Vec<(String, DirEntryKind)>, usize), TranscriptError> {
            if max_entries == 0 {
                return Ok((Vec::new(), 0));
            }
            let mut entries = fs::read_dir(&self.path).map_err(|source| TranscriptError::Io {
                path: self.path.clone(),
                source,
            })?;
            let mut out = Vec::new();
            let mut visited: usize = 0;
            while visited < max_entries {
                let Some(res) = entries.next() else {
                    break;
                };
                visited += 1;
                let entry = res.map_err(|source| TranscriptError::Io {
                    path: self.path.clone(),
                    source,
                })?;
                let p = entry.path();
                let meta = fs::symlink_metadata(&p).map_err(|source| TranscriptError::Io {
                    path: p.clone(),
                    source,
                })?;
                if crowprims_store::is_symlink_or_reparse_point(&meta) {
                    return Err(TranscriptError::UnsafeSource { path: p });
                }
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let kind = if meta.is_dir() {
                    DirEntryKind::Directory
                } else if meta.is_file() {
                    DirEntryKind::RegularFile
                } else {
                    DirEntryKind::Other
                };
                out.push((name, kind));
            }
            out.sort_by(|a, b| a.0.cmp(&b.0));
            Ok((out, visited))
        }

        pub(crate) fn check_optional_regular_leaf(
            &self,
            leaf_name: &str,
        ) -> Result<bool, TranscriptError> {
            let display = self.path.join(leaf_name);
            validate_single_segment(leaf_name, &display)?;
            match fs::symlink_metadata(&display) {
                Ok(meta) => {
                    if crowprims_store::is_symlink_or_reparse_point(&meta) || !meta.is_file() {
                        Err(TranscriptError::UnsafeSource { path: display })
                    } else {
                        Ok(true)
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(source) => Err(TranscriptError::Io {
                    path: display,
                    source,
                }),
            }
        }

        pub(crate) fn classify_child(
            &self,
            name: &str,
        ) -> Result<Option<DirEntryKind>, TranscriptError> {
            let display = self.path.join(name);
            validate_single_segment(name, &display)?;
            match fs::symlink_metadata(&display) {
                Ok(meta) => {
                    if crowprims_store::is_symlink_or_reparse_point(&meta) {
                        Err(TranscriptError::UnsafeSource { path: display })
                    } else if meta.is_dir() {
                        Ok(Some(DirEntryKind::Directory))
                    } else if meta.is_file() {
                        Ok(Some(DirEntryKind::RegularFile))
                    } else {
                        Err(TranscriptError::UnsafeSource { path: display })
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(source) => Err(TranscriptError::Io {
                    path: display,
                    source,
                }),
            }
        }

        pub(crate) fn leaf_modified_time(&self, leaf_name: &str) -> Option<std::time::SystemTime> {
            let display = self.path.join(leaf_name);
            validate_single_segment(leaf_name, &display).ok()?;
            let meta = fs::symlink_metadata(&display).ok()?;
            if crowprims_store::is_symlink_or_reparse_point(&meta) || !meta.is_file() {
                return None;
            }
            meta.modified().ok()
        }

        pub(crate) fn open_regular_leaf(&self, leaf_name: &str) -> Result<File, TranscriptError> {
            let display = self.path.join(leaf_name);
            validate_single_segment(leaf_name, &display)?;
            run_post_admit_hook(&display);
            self.verify_chain_unchanged()?;
            let pre_id = stat_regular_identity_nofollow(&display, false)?;
            let file =
                crowprims_store::open_regular_nofollow(&display).map_err(|err| match err {
                    crowprims_store::StoreError::Io { source, .. }
                        if source.kind() == std::io::ErrorKind::NotFound =>
                    {
                        TranscriptError::SourceChangedDuringRead {
                            path: display.clone(),
                        }
                    }
                    other => TranscriptError::from(other),
                })?;
            let hmeta = file.metadata().map_err(|source| TranscriptError::Io {
                path: display.clone(),
                source,
            })?;
            if !hmeta.is_file() || crowprims_store::is_symlink_or_reparse_point(&hmeta) {
                return Err(TranscriptError::UnsafeSource { path: display });
            }
            let opened_id = identity_from_metadata(&hmeta);
            if opened_id != pre_id {
                return Err(TranscriptError::SourceChangedDuringRead { path: display });
            }
            self.verify_chain_unchanged()?;
            Ok(file)
        }

        #[allow(clippy::too_many_lines)]
        pub(crate) fn open_sqlite_leaf_250ms(
            &self,
            db_name: &str,
        ) -> Result<PinnedSqliteConnection, TranscriptError> {
            let display = self.path.join(db_name);
            validate_single_segment(db_name, &display)?;
            run_post_admit_hook(&display);
            self.verify_chain_unchanged()?;

            // Handle-free `fs::symlink_metadata` checks open zero raw
            // OS handles on `<db>`, `-wal`, `-shm`, or `-journal` before,
            // during, or after `SQLite` opens the database.
            let pre_id = stat_regular_identity_nofollow(&display, false)?;
            let wal_display = self.path.join(format!("{db_name}-wal"));
            let shm_display = self.path.join(format!("{db_name}-shm"));
            let journal_display = self.path.join(format!("{db_name}-journal"));

            for attempt in 0..=1_u8 {
                if attempt > 0 {
                    self.verify_chain_unchanged()?;
                    let retry_id = stat_regular_identity_nofollow(&display, true)?;
                    if retry_id != pre_id {
                        return Err(TranscriptError::SourceChangedDuringRead { path: display });
                    }
                }

                let wal_len = stat_optional_sidecar_nofollow_len(&wal_display)?;
                let shm_len = stat_optional_sidecar_nofollow_len(&shm_display)?;
                let journal_len = stat_optional_sidecar_nofollow_len(&journal_display)?;
                if attempt == 0
                    && !(wal_len.is_some() && journal_len.is_some())
                    && matches!(journal_len, None | Some(0))
                    && is_incomplete_wal_shm_pair(wal_len, shm_len)
                {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                refuse_unrecoverable_readonly_sidecars(&display, wal_len, shm_len, journal_len)?;

                run_pre_sqlite_open_hook(&display);

                let conn = match crowprims_store::open_readonly_wal_sqlite_with_timeout_no_retry(
                    &display,
                    Some(Duration::from_millis(250)),
                ) {
                    Ok(c) => c,
                    Err(crowprims_store::StoreError::Io { source, .. })
                        if source.kind() == std::io::ErrorKind::NotFound =>
                    {
                        return Err(TranscriptError::SourceChangedDuringRead { path: display });
                    }
                    Err(store_err)
                        if attempt == 0
                            && crate::fs_pinned::is_retryable_store_open_error(&store_err) =>
                    {
                        self.verify_chain_unchanged()?;
                        let err_id = stat_regular_identity_nofollow(&display, true)?;
                        if err_id != pre_id {
                            return Err(TranscriptError::SourceChangedDuringRead { path: display });
                        }
                        let ew = stat_optional_sidecar_nofollow_len(&wal_display)?;
                        let es = stat_optional_sidecar_nofollow_len(&shm_display)?;
                        let ej = stat_optional_sidecar_nofollow_len(&journal_display)?;
                        if ew.is_some() && ej.is_some() {
                            return Err(TranscriptError::UnsafeSource { path: display });
                        }
                        let transitioned = matches!(ej, None | Some(0))
                            && (matches!(
                                store_err,
                                crowprims_store::StoreError::SourceChangedDuringRead { .. }
                            ) || (shm_len.is_some() && (es.is_none() || ew.is_none()))
                                || (shm_len.is_none() && es.is_some())
                                || is_incomplete_wal_shm_pair(ew, es));
                        if transitioned {
                            std::thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                        return Err(TranscriptError::from(store_err));
                    }
                    Err(other) => return Err(TranscriptError::from(other)),
                };

                let identity_res = (|| -> Result<(), TranscriptError> {
                    self.verify_chain_unchanged()?;
                    crowprims_store::reverify_regular_after_open(&display)?;
                    let post_id = stat_regular_identity_nofollow(&display, true)?;
                    if post_id != pre_id {
                        return Err(TranscriptError::SourceChangedDuringRead {
                            path: display.clone(),
                        });
                    }
                    if let Some(conn_path) = conn.path().filter(|p| !p.is_empty()) {
                        let conn_id = stat_regular_identity_nofollow(Path::new(conn_path), true)?;
                        if conn_id != pre_id {
                            return Err(TranscriptError::SourceChangedDuringRead {
                                path: display.clone(),
                            });
                        }
                    }
                    verify_sqlite_not_moved(&conn, &display)?;
                    Ok(())
                })();
                if let Err(err) = identity_res {
                    let _ = conn.execute_batch("COMMIT;");
                    drop(conn);
                    return Err(err);
                }

                let sidecar_res = (|| -> Result<SidecarLens, TranscriptError> {
                    let pw = stat_optional_sidecar_nofollow_len(&wal_display)?;
                    let ps = stat_optional_sidecar_nofollow_len(&shm_display)?;
                    let pj = stat_optional_sidecar_nofollow_len(&journal_display)?;
                    Ok((pw, ps, pj))
                })();
                let (post_wal, post_shm, post_journal) = match sidecar_res {
                    Ok(t) => t,
                    Err(err) => {
                        let _ = conn.execute_batch("COMMIT;");
                        drop(conn);
                        return Err(err);
                    }
                };
                if post_wal.is_some() && post_journal.is_some() {
                    let _ = conn.execute_batch("COMMIT;");
                    drop(conn);
                    return Err(TranscriptError::UnsafeSource { path: display });
                }
                if post_journal.is_some_and(|n| n > 0) {
                    let _ = conn.execute_batch("COMMIT;");
                    drop(conn);
                    return Err(TranscriptError::SourceChangedDuringRead { path: display });
                }
                let sidecar_transitioned = (shm_len.is_some()
                    && (post_shm.is_none() || post_wal.is_none()))
                    || (shm_len.is_none() && post_shm.is_some())
                    || is_incomplete_wal_shm_pair(post_wal, post_shm);
                if sidecar_transitioned {
                    let _ = conn.execute_batch("COMMIT;");
                    drop(conn);
                    if attempt == 0 {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    return Err(TranscriptError::SourceChangedDuringRead { path: display });
                }

                return Ok(PinnedSqliteConnection::new(conn));
            }

            Err(TranscriptError::SourceChangedDuringRead { path: display })
        }
    }
}

pub(crate) use imp::AdmittedDir;

fn is_retryable_store_open_error(store_err: &crowprims_store::StoreError) -> bool {
    match store_err {
        crowprims_store::StoreError::SourceChangedDuringRead { .. } => true,
        crowprims_store::StoreError::Sqlite { source, .. } => matches!(
            source,
            rusqlite::Error::SqliteFailure(err, _)
                if err.extended_code != 1550
                    && matches!(
                        err.code,
                        rusqlite::ErrorCode::CannotOpen | rusqlite::ErrorCode::ReadOnly
                    )
        ),
        crowprims_store::StoreError::UnsafeSource { .. }
        | crowprims_store::StoreError::Io { .. } => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::{Command, Stdio};

    #[cfg(unix)]
    #[test]
    fn unix_read_entries_counts_rejected_non_utf8_names_against_max_entries() {
        use rustix::fs::FileType;
        use std::ffi::{CString, OsStr};
        use std::os::unix::ffi::OsStrExt;

        let dir_path = Path::new("/tmp/non-utf8-dir");

        let raw_names: Vec<CString> = vec![
            CString::new(".").unwrap(),
            CString::new("..").unwrap(),
            CString::new(b"bad-\xff-1".to_vec()).unwrap(),
            CString::new(b"bad-\xfe-2".to_vec()).unwrap(),
            CString::new(b"bad-\xfd-3".to_vec()).unwrap(),
            CString::new("reachable-only-if-unbounded.jsonl").unwrap(),
        ];
        let mut stat_calls = 0_usize;
        let (entries, visited) = imp::collect_unix_dir_entries_for_test(
            raw_names.iter().map(|c| Ok(c.as_c_str())),
            3,
            dir_path,
            |cstr| {
                stat_calls += 1;
                assert_ne!(
                    cstr.to_bytes(),
                    b"reachable-only-if-unbounded.jsonl",
                    "iterator must stop at max_entries=3 after three non-UTF-8 entries"
                );
                Ok(FileType::RegularFile)
            },
        )
        .unwrap();
        assert!(entries.is_empty());
        assert_eq!(visited, 3);
        assert_eq!(stat_calls, 3);

        let (entries4, visited4) = imp::collect_unix_dir_entries_for_test(
            raw_names.iter().map(|c| Ok(c.as_c_str())),
            4,
            dir_path,
            |_| Ok(FileType::RegularFile),
        )
        .unwrap();
        assert_eq!(visited4, 4);
        assert_eq!(entries4.len(), 1);
        assert_eq!(entries4[0].0, "reachable-only-if-unbounded.jsonl");

        let symlink_stream: Vec<CString> =
            vec![CString::new(b"bad-\xff-symlink".to_vec()).unwrap()];
        let sym_err = imp::collect_unix_dir_entries_for_test(
            symlink_stream.iter().map(|c| Ok(c.as_c_str())),
            3,
            dir_path,
            |_| Ok(FileType::Symlink),
        )
        .unwrap_err();
        assert!(matches!(sym_err, TranscriptError::UnsafeSource { .. }));

        let tmp = tempfile::tempdir().unwrap();
        let first_bad = tmp.path().join(OsStr::from_bytes(b"bad-\xff-0"));
        if File::create(&first_bad).is_ok() {
            for idx in 1_u8..6 {
                let name = [b'b', b'a', b'd', b'-', 0xff, b'-', b'0' + idx];
                File::create(tmp.path().join(OsStr::from_bytes(&name))).unwrap();
            }
            let admitted = AdmittedDir::open_root(tmp.path(), false).unwrap();
            let (live_entries, live_visited) = admitted.read_entries_with_visited(3).unwrap();
            assert!(live_entries.is_empty());
            assert_eq!(live_visited, 3);
        }
    }

    #[test]
    fn hardlinked_user_backup_files_and_non_regular_refusals_work_without_staging() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("store");
        let backup = tmp.path().join("backup");
        fs::create_dir_all(&store).unwrap();
        fs::create_dir_all(&backup).unwrap();

        let db_path = store.join("session.sqlite");
        {
            let writer = Connection::open(&db_path).unwrap();
            writer
                .execute_batch("CREATE TABLE t (v INTEGER); INSERT INTO t VALUES (99);")
                .unwrap();
        }
        let jsonl_path = store.join("turns.jsonl");
        fs::write(&jsonl_path, b"{\"ok\":true}\n").unwrap();

        // User or backup tool hard-links both store files (`st_nlink == 2`):
        // reader must succeed without false `UnsafeSource` rejection and leave
        // link counts untouched!
        fs::hard_link(&db_path, backup.join("session.sqlite.bak")).unwrap();
        fs::hard_link(&jsonl_path, backup.join("turns.jsonl.bak")).unwrap();

        let admitted = AdmittedDir::open_root(&store, false).unwrap();
        let conn = admitted.open_sqlite_leaf_250ms("session.sqlite").unwrap();
        let val: i64 = conn.query_row("SELECT v FROM t", [], |r| r.get(0)).unwrap();
        assert_eq!(val, 99);

        let mut jf = admitted.open_regular_leaf("turns.jsonl").unwrap();
        let mut content = String::new();
        jf.read_to_string(&mut content).unwrap();
        assert_eq!(content, "{\"ok\":true}\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(fs::symlink_metadata(&db_path).unwrap().nlink(), 2);
            assert_eq!(fs::symlink_metadata(&jsonl_path).unwrap().nlink(), 2);

            // Symlinks and writerless FIFOs still fail closed immediately without blocking:
            std::os::unix::fs::symlink(&db_path, store.join("sym.sqlite")).unwrap();
            assert!(matches!(
                admitted.open_sqlite_leaf_250ms("sym.sqlite"),
                Err(TranscriptError::UnsafeSource { .. })
            ));
            let fifo_path = store.join("fifo.jsonl");
            let st = Command::new("mkfifo").arg(&fifo_path).status().unwrap();
            assert!(st.success());
            let t0 = std::time::Instant::now();
            assert!(matches!(
                admitted.open_regular_leaf("fifo.jsonl"),
                Err(TranscriptError::UnsafeSource { .. })
            ));
            assert!(t0.elapsed() < Duration::from_secs(1));
        }
    }

    #[test]
    #[ignore = "subprocess helper invoked by two_independent_reader_processes_succeed_concurrently_on_one_live_wal_store"]
    fn child_live_wal_reader_helper() {
        let dir_str = std::env::var("CROWPRIMS_TEST_CHILD_READER_DIR").expect("reader dir");
        let admitted = AdmittedDir::open_root(Path::new(&dir_str), false).expect("open_root");
        let conn = admitted
            .open_sqlite_leaf_250ms("session.sqlite")
            .expect("open_sqlite_leaf_250ms");
        let v: String = conn
            .query_row("SELECT msg FROM turns WHERE id = 1", [], |r| r.get(0))
            .expect("query live wal");
        println!("READY:{v}");
        std::io::stdout().flush().unwrap();

        let mut line = String::new();
        let stdin = std::io::stdin();
        let _ = stdin.lock().read_line(&mut line);

        // Re-query while holding snapshot open concurrently with sibling reader process:
        let v2: String = conn
            .query_row("SELECT msg FROM turns WHERE id = 1", [], |r| r.get(0))
            .expect("re-query live wal");
        println!("DONE:{v2}");
        std::io::stdout().flush().unwrap();
    }

    #[test]
    fn two_independent_reader_processes_succeed_concurrently_on_one_live_wal_store() {
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("live_wal_store");
        fs::create_dir_all(&store_dir).unwrap();
        let db_path = store_dir.join("session.sqlite");

        // Keep an active WAL writer open with uncheckpointed WAL frames:
        let writer = Connection::open(&db_path).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA wal_autocheckpoint = 0;
                 CREATE TABLE turns (id INTEGER PRIMARY KEY, msg TEXT NOT NULL);
                 INSERT INTO turns VALUES (1, 'UNCHECKPOINTED_LIVE_WAL_TURN');",
            )
            .unwrap();
        assert!(store_dir.join("session.sqlite-wal").exists());

        let exe = std::env::current_exe().unwrap();
        let spawn_reader = || {
            let mut child = Command::new(&exe)
                .args([
                    "--exact",
                    "fs_pinned::tests::child_live_wal_reader_helper",
                    "--ignored",
                    "--nocapture",
                ])
                .env("CROWPRIMS_TEST_CHILD_READER_DIR", &store_dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn child reader");
            let stdin = child.stdin.take().unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            (child, stdin, stdout)
        };

        let (mut c1, mut in1, mut out1) = spawn_reader();
        let (mut c2, mut in2, mut out2) = spawn_reader();

        let wait_for_prefix = |reader: &mut BufReader<std::process::ChildStdout>, prefix: &str| {
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).unwrap();
                assert!(n > 0, "child exited before emitting {prefix}");
                if let Some(rest) = line.trim().strip_prefix(prefix) {
                    return rest.to_owned();
                }
            }
        };

        // Both child processes hold `PinnedSqliteConnection` open simultaneously!
        let r1 = wait_for_prefix(&mut out1, "READY:");
        let r2 = wait_for_prefix(&mut out2, "READY:");
        assert_eq!(r1, "UNCHECKPOINTED_LIVE_WAL_TURN");
        assert_eq!(r2, "UNCHECKPOINTED_LIVE_WAL_TURN");

        // While both child processes AND the writer are open, an in-process
        // reader also succeeds and writer can append another turn without being
        // blocked from operating on its files:
        let local_admitted = AdmittedDir::open_root(&store_dir, false).unwrap();
        let local_conn = local_admitted
            .open_sqlite_leaf_250ms("session.sqlite")
            .unwrap();
        let local_v: String = local_conn
            .query_row("SELECT msg FROM turns WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(local_v, "UNCHECKPOINTED_LIVE_WAL_TURN");
        drop(local_conn);

        writeln!(in1, "GO").unwrap();
        writeln!(in2, "GO").unwrap();
        drop(in1);
        drop(in2);

        let d1 = wait_for_prefix(&mut out1, "DONE:");
        let d2 = wait_for_prefix(&mut out2, "DONE:");
        assert_eq!(d1, "UNCHECKPOINTED_LIVE_WAL_TURN");
        assert_eq!(d2, "UNCHECKPOINTED_LIVE_WAL_TURN");
        assert!(c1.wait().unwrap().success());
        assert!(c2.wait().unwrap().success());
        drop(writer);
    }

    #[test]
    fn pinned_sqlite_enforces_memory_temp_store_and_interrupts_unbounded_vdbe_sort_and_rejects_reserved_device_names(
    ) {
        // Cross-target non-Unix admission and reserved Windows device names
        for reserved in ["CON", "nul.jsonl", "prn.sqlite", "COM1.log", "lpt9"] {
            assert!(matches!(
                validate_single_segment(reserved, Path::new(reserved)),
                Err(TranscriptError::UnsafeSource { .. })
            ));
        }

        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("sort.sqlite");
        {
            let mut writer = Connection::open(&db_path).unwrap();
            writer
                .execute_batch("CREATE TABLE raw_msgs (seq INTEGER, body TEXT);")
                .unwrap();
            let tx = writer.transaction().unwrap();
            for idx in 0_i64..15_000 {
                tx.execute(
                    "INSERT INTO raw_msgs VALUES (?1, 'payload')",
                    rusqlite::params![15_000 - idx],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }

        let admitted = AdmittedDir::open_root(tmp.path(), false).unwrap();
        let mut conn = admitted.open_sqlite_leaf_250ms("sort.sqlite").unwrap();
        let temp_store: i64 = conn
            .query_row("PRAGMA temp_store;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(temp_store, 2, "PRAGMA temp_store must be MEMORY (2)");
        let attached_limit = conn
            .limit(rusqlite::limits::Limit::SQLITE_LIMIT_ATTACHED)
            .unwrap();
        assert_eq!(attached_limit, 0);
        let worker_limit = conn
            .limit(rusqlite::limits::Limit::SQLITE_LIMIT_WORKER_THREADS)
            .unwrap();
        assert_eq!(worker_limit, 0);

        // Tight 1024B scan budget => 12,288 VDBE opcodes max: unindexed 15,000-row
        // GROUP BY / ORDER BY aborts inside SQLite VM well before scanning all rows!
        conn.install_scan_budget(1024);
        let err = conn
            .query_row(
                "SELECT COUNT(*) FROM (SELECT seq FROM raw_msgs GROUP BY seq ORDER BY seq DESC)",
                [],
                |r| r.get::<_, i64>(0),
            )
            .expect_err(
                "15,000-row unindexed GROUP BY + ORDER BY must interrupt under 1024B budget",
            );
        assert!(matches!(
            err,
            rusqlite::Error::SqliteFailure(ffi_err, _)
                if ffi_err.code == rusqlite::ErrorCode::OperationInterrupted
        ));
        assert!(
            conn.vdbe_steps_executed() <= 13_000,
            "expected VDBE budget interruption <= 13000 steps, got {}",
            conn.vdbe_steps_executed()
        );
        // Drop must disarm progress_handler and COMMIT cleanly without panicking.
        drop(conn);
    }

    #[test]
    fn retryable_store_open_error_includes_stage1_stage2_source_changed_and_excludes_symlinks() {
        let p = PathBuf::from("summaries.db");
        assert!(is_retryable_store_open_error(
            &crowprims_store::StoreError::SourceChangedDuringRead { path: p.clone() }
        ));
        assert!(is_retryable_store_open_error(
            &crowprims_store::StoreError::Sqlite {
                path: p.clone(),
                source: rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN),
                    None,
                ),
            }
        ));
        assert!(!is_retryable_store_open_error(
            &crowprims_store::StoreError::Sqlite {
                path: p.clone(),
                source: rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(1550), // SQLITE_CANTOPEN_SYMLINK
                    None,
                ),
            }
        ));
        assert!(!is_retryable_store_open_error(
            &crowprims_store::StoreError::UnsafeSource { path: p }
        ));
    }
}
