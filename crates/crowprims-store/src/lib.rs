//! Content-free, format-agnostic OS filesystem and `SQLite` admission primitives
//! shared by `crowprims` workspace crates.
//!
//! This crate enters the transitive dependency tree of `crowprims-sessions`
//! consumers (including background daemons) and must remain permanently
//! content-free, stateless, and free of harness-specific or transcript types.

use rusqlite::{Connection, OpenFlags};
use std::fs::{self, File};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Low-level read-only filesystem and `SQLite` admission error.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Underlying filesystem I/O failure.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path that failed the operation.
        path: PathBuf,
        /// OS error.
        #[source]
        source: std::io::Error,
    },
    /// Underlying `SQLite` failure.
    #[error("SQLite error at {path}: {source}")]
    Sqlite {
        /// Database path.
        path: PathBuf,
        /// `rusqlite` error.
        #[source]
        source: rusqlite::Error,
    },
    /// Refused symlink, reparse point, or non-regular file leaf/sidecar.
    #[error("refusing symlinked or non-regular source at {path}")]
    UnsafeSource {
        /// Refused path.
        path: PathBuf,
    },
    /// Source disappeared or changed type while opening.
    #[error("source changed during read at {path}")]
    SourceChangedDuringRead {
        /// Changed path.
        path: PathBuf,
    },
}

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` flag (`0x0400`), covering
/// non-surrogate reparse tags where `FileType::is_symlink()` returns `false`.
#[cfg_attr(not(windows), allow(dead_code))]
const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[cfg_attr(not(windows), allow(dead_code))]
#[must_use]
const fn has_windows_reparse_point_attribute(file_attributes: u32) -> bool {
    (file_attributes & WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

/// Return `true` if `metadata` describes a symbolic link or Windows reparse point.
#[must_use]
pub fn is_symlink_or_reparse_point(metadata: &fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if has_windows_reparse_point_attribute(metadata.file_attributes()) {
            return true;
        }
    }
    false
}

/// Validate a single path/session identifier segment against traversal,
/// separator, control-character, and length hazards.
#[must_use]
pub fn is_safe_session_segment(segment: &str, max_chars: usize, forbid_colon: bool) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment.chars().count() <= max_chars
        && !segment.contains('/')
        && !segment.contains('\\')
        && (!forbid_colon || !segment.contains(':'))
        && !segment.contains('\0')
        && !segment.chars().any(char::is_control)
}

/// Return `true` if any component prefix of `path` is a symbolic link or
/// Windows reparse point.
#[must_use]
pub fn path_has_symlink(path: &Path) -> bool {
    let mut prefix = PathBuf::new();
    for component in path.components() {
        prefix.push(component.as_os_str());
        if fs::symlink_metadata(&prefix)
            .is_ok_and(|metadata| is_symlink_or_reparse_point(&metadata))
        {
            return true;
        }
    }
    false
}

/// Pre-check that `path` exists as a regular file and is not a symbolic link or
/// Windows reparse point.
///
/// For file reads, pair with [`open_regular_nofollow`] so the descriptor open
/// itself refuses a planted symlink atomically and verifies the opened handle.
///
/// # Errors
///
/// Returns [`StoreError::UnsafeSource`] if `path` is a symlink, reparse point,
/// or non-regular file, or [`StoreError::Io`] if metadata cannot be read.
pub fn ensure_regular_nofollow(path: &Path) -> Result<(), StoreError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if is_symlink_or_reparse_point(&metadata) || !metadata.is_file() {
        return Err(StoreError::UnsafeSource {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

/// Perform a raw no-follow read open without post-open handle type filtering,
/// using non-blocking open flags on Unix so a raced writerless FIFO cannot
/// stall descriptor acquisition before the caller inspects `File::metadata()`.
///
/// Preserved for existing `crowprims-sessions` callers that compare the opened
/// handle's `metadata()` against a prior stat to distinguish `SourceChangedDuringRead`
/// from `UnsafeSource`. New callers opening leaf files directly must use
/// [`open_regular_nofollow`].
///
/// # Errors
///
/// Returns [`StoreError::UnsafeSource`] when the OS `O_NOFOLLOW` open itself
/// rejects a trailing symlink, or [`StoreError::Io`] on underlying open failure.
pub fn open_nofollow_raw(path: &Path) -> Result<File, StoreError> {
    #[cfg(unix)]
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE (0x1 | 0x2 | 0x4)
        // ensures the reader never prevents a running harness from renaming or
        // deleting its own files; FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000) |
        // FILE_FLAG_BACKUP_SEMANTICS (0x0200_0000) opens planted final reparse
        // points and raced directories as handles so caller metadata verification
        // can detect and classify them cleanly.
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x0000_0001 | 0x0000_0002 | 0x0000_0004)
            .custom_flags(0x0020_0000 | 0x0200_0000)
            .open(path)
    };
    #[cfg(not(any(unix, windows)))]
    let file = File::open(path);

    file.map_err(|source| {
        if is_nofollow_refusal(&source) {
            StoreError::UnsafeSource {
                path: path.to_path_buf(),
            }
        } else {
            StoreError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
    })
}

/// Open a regular leaf file for reading without following a trailing symlink,
/// without blocking on a Unix FIFO, and verifying that both pre-open metadata
/// and the opened handle describe a regular file (not a directory, FIFO,
/// device, symlink, or Windows reparse point).
///
/// # Errors
///
/// Returns [`StoreError::UnsafeSource`] if `path` or the opened handle resolves
/// to a symlink, reparse point, directory, FIFO, or other non-regular file, or
/// [`StoreError::Io`] on underlying open/metadata failure.
pub fn open_regular_nofollow(path: &Path) -> Result<File, StoreError> {
    ensure_regular_nofollow(path)?;
    open_regular_handle_nofollow(path)
}

fn open_regular_handle_nofollow(path: &Path) -> Result<File, StoreError> {
    let opened = open_nofollow_raw(path)?;
    let metadata = opened.metadata().map_err(|source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() || is_symlink_or_reparse_point(&metadata) {
        return Err(StoreError::UnsafeSource {
            path: path.to_path_buf(),
        });
    }
    Ok(opened)
}

#[cfg(unix)]
fn is_nofollow_refusal(source: &std::io::Error) -> bool {
    let Some(code) = source.raw_os_error() else {
        return false;
    };
    if code == libc::ELOOP {
        return true;
    }
    #[cfg(target_os = "freebsd")]
    if code == libc::EMLINK {
        return true;
    }
    #[cfg(target_os = "netbsd")]
    if code == libc::EFTYPE {
        return true;
    }
    false
}

#[cfg(not(unix))]
fn is_nofollow_refusal(_source: &std::io::Error) -> bool {
    false
}

/// Re-verify a database path after `SQLite` opened it.
///
/// # Errors
///
/// Returns [`StoreError::SourceChangedDuringRead`] if `path` disappeared,
/// [`StoreError::UnsafeSource`] if replaced by a symlink, reparse point, or
/// non-regular file, or [`StoreError::Io`] on other stat errors.
pub fn reverify_regular_after_open(path: &Path) -> Result<(), StoreError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            StoreError::SourceChangedDuringRead {
                path: path.to_path_buf(),
            }
        } else {
            StoreError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
    })?;
    if is_symlink_or_reparse_point(&metadata) || !metadata.is_file() {
        return Err(StoreError::UnsafeSource {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

/// Verify that an optional `SQLite` sidecar (`-wal`, `-shm`, or `-journal`) is
/// either absent (`NotFound`) or a regular non-symlink/non-reparse file,
/// returning `Ok(Some(len))` when present.
fn verify_optional_sidecar_regular_len(sidecar: &Path) -> Result<Option<u64>, StoreError> {
    match fs::symlink_metadata(sidecar) {
        Ok(meta) => {
            if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
                Err(StoreError::UnsafeSource {
                    path: sidecar.to_path_buf(),
                })
            } else {
                Ok(Some(meta.len()))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(StoreError::Io {
            path: sidecar.to_path_buf(),
            source,
        }),
    }
}

/// Check whether a named table exists in `sqlite_master` using a parameterized
/// single-name query.
///
/// # Errors
///
/// Returns [`StoreError::Sqlite`] if querying `sqlite_master` fails.
pub fn table_exists(connection: &Connection, table: &str, path: &Path) -> Result<bool, StoreError> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
            [table],
            |row| row.get(0),
        )
        .map_err(|source| StoreError::Sqlite {
            path: path.to_path_buf(),
            source,
        })
}

/// Format an OS path string into an RFC-3986 `file:` `SQLite` URI carrying
/// `?immutable=1`, normalizing Windows verbatim drive (`\\?\C:\...`) and UNC
/// (`\\?\UNC\server\share\...` or `\\server\share\...`) prefixes.
#[must_use]
pub fn format_sqlite_immutable_uri_str(raw: &str, is_windows: bool) -> String {
    format_sqlite_file_uri_str(raw, "immutable=1", is_windows)
}

#[must_use]
fn format_sqlite_file_uri_str(raw: &str, query: &str, is_windows: bool) -> String {
    let (prefix, cleaned) = if is_windows {
        if raw
            .get(..8)
            .is_some_and(|head| head.eq_ignore_ascii_case(r"\\?\UNC\"))
        {
            ("file:////", &raw[8..])
        } else if let Some(stripped) = raw.strip_prefix(r"\\?\") {
            ("file:///", stripped)
        } else if raw.starts_with(r"\\") || raw.starts_with("//") {
            ("file:////", raw.trim_start_matches(['\\', '/']))
        } else {
            ("file:///", raw.trim_start_matches(['\\', '/']))
        }
    } else {
        ("file:///", raw.trim_start_matches('/'))
    };
    let mut uri = String::from(prefix);
    for byte in cleaned.bytes() {
        if is_windows && byte == b'\\' {
            uri.push('/');
        } else if is_windows && byte == b':' {
            uri.push(':');
        } else if matches!(
            byte,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/'
        ) {
            uri.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri.push('?');
    uri.push_str(query);
    uri
}

fn sqlite_file_uri_with_query(path: &Path, query: &str) -> Result<String, StoreError> {
    let Some(raw) = path.to_str() else {
        return Err(StoreError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "SQLite path is not valid UTF-8",
            ),
        });
    };
    Ok(format_sqlite_file_uri_str(raw, query, cfg!(windows)))
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut raw = path.as_os_str().to_os_string();
    raw.push(suffix);
    PathBuf::from(raw)
}

/// Open a `SQLite` database strictly read-only without creating `-wal` / `-shm`
/// sidecar litter on cleanly closed WAL-mode databases, while still reading
/// uncheckpointed frames when a live `-wal` sidecar is present on disk.
///
/// Equivalent to `open_readonly_wal_sqlite_with_timeout(path, None)`.
///
/// **Caller precondition:** Because `fs::canonicalize` is applied to
/// `path.parent()` (to tolerate OS root aliases such as macOS `/var -> /private/var`
/// and `/tmp -> /private/tmp` without tripping `SQLITE_CANTOPEN_SYMLINK`),
/// callers must verify that store-relative ancestor directories beneath their
/// admitted root contain no symbolic links (via [`path_has_symlink`]) before
/// calling this function.
///
/// # Errors
///
/// Returns [`StoreError::UnsafeSource`] on symlinked/non-regular leaf or
/// `-wal`/`-shm`/`-journal` sidecars, [`StoreError::Io`] on filesystem errors,
/// or [`StoreError::Sqlite`] on `SQLite` open/transaction failures.
pub fn open_readonly_wal_sqlite(path: &Path) -> Result<Connection, StoreError> {
    open_readonly_wal_sqlite_with_timeout(path, None)
}

/// Open a `SQLite` database strictly read-only (see [`open_readonly_wal_sqlite`]),
/// applying an optional `busy_timeout` when a live `-wal` sidecar is present so
/// concurrent writers checkpointing WAL frames do not fail `BEGIN;` immediately.
///
/// **Caller precondition:** Callers must verify that store-relative ancestor
/// directories beneath their admitted root contain no symbolic links before
/// calling this function.
///
/// # Errors
///
/// Returns [`StoreError::UnsafeSource`] on symlinked/non-regular leaf or
/// `-wal`/`-shm`/`-journal` sidecars, [`StoreError::Io`] on filesystem errors,
/// or [`StoreError::Sqlite`] on `SQLite` open/transaction failures.
#[allow(clippy::too_many_lines)]
pub fn open_readonly_wal_sqlite_with_timeout(
    path: &Path,
    live_wal_busy_timeout: Option<Duration>,
) -> Result<Connection, StoreError> {
    ensure_regular_nofollow(path)?;
    let (Some(parent), Some(file_name)) = (path.parent(), path.file_name()) else {
        return Err(StoreError::UnsafeSource {
            path: path.to_path_buf(),
        });
    };
    let parent_base = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    // Canonicalize only the parent directory so macOS system symlinks (/var ->
    // /private/var, /tmp -> /private/tmp) do not trip SQLITE_CANTOPEN_SYMLINK,
    // while keeping `file_name` unresolved so SQLITE_OPEN_NOFOLLOW still
    // atomically refuses a symlink planted at the database leaf. Callers must
    // reject symlinks on store-relative ancestor paths prior to calling.
    let canonical_parent = fs::canonicalize(parent_base).map_err(|source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let open_path = canonical_parent.join(file_name);
    ensure_regular_nofollow(&open_path)?;
    let wal_path = sidecar_path(&open_path, "-wal");
    let shm_path = sidecar_path(&open_path, "-shm");
    let journal_path = sidecar_path(&open_path, "-journal");
    let shm_len = verify_optional_sidecar_regular_len(&shm_path)?;
    let journal_len = verify_optional_sidecar_regular_len(&journal_path)?;
    let wal_len = verify_optional_sidecar_regular_len(&wal_path)?;

    if wal_len.is_some() && journal_len.is_some() {
        return Err(StoreError::UnsafeSource {
            path: path.to_path_buf(),
        });
    }
    // Refuse non-empty rollback journals and incomplete `-wal`/`-shm` sidecar
    // pairs before invoking `sqlite3_open_v2`, so SQLite never attempts
    // hot-journal recovery or `-shm`/`-wal` sidecar synthesis on disk.
    if journal_len.is_some_and(|n| n > 0) {
        return Err(StoreError::Sqlite {
            path: path.to_path_buf(),
            source: rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY_RECOVERY),
                Some(
                    "refusing read-only SQLite open with unrecovered non-empty rollback journal"
                        .to_owned(),
                ),
            ),
        });
    }
    let has_shm = shm_len.is_some();
    if (wal_len.is_some_and(|n| n > 0) && !has_shm) || (wal_len.is_none() && has_shm) {
        return Err(StoreError::Sqlite {
            path: path.to_path_buf(),
            source: rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY_CANTINIT),
                Some(
                    "refusing read-only WAL open with incomplete -wal/-shm sidecar pair (zero-disk-write invariant)"
                        .to_owned(),
                ),
            ),
        });
    }

    // Read-only WAL and truncated-WAL live-writer rule:
    // - Use `?immutable=1` ONLY when `-shm` is absent (`wal_len` is `None` or `Some(0)`).
    // - Whenever `-shm` is present (with `wal_len` `Some(0)` after `TRUNCATE`
    //   checkpoint / pre-first-write or `Some(> 0)`), open with
    //   `?mode=ro&readonly_shm=1` so WAL read locks coordinate with live writers
    //   while `-shm` is never created, truncated, or extended on disk.
    let uri = if has_shm {
        sqlite_file_uri_with_query(&open_path, "mode=ro&readonly_shm=1")?
    } else {
        sqlite_file_uri_with_query(&open_path, "immutable=1")?
    };
    let connection = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|source| {
        if matches!(
            &source,
            rusqlite::Error::SqliteFailure(err, _) if err.extended_code == 1550
        ) {
            StoreError::UnsafeSource {
                path: path.to_path_buf(),
            }
        } else {
            StoreError::Sqlite {
                path: path.to_path_buf(),
                source,
            }
        }
    })?;

    reverify_regular_after_open(&open_path)?;
    let post_wal_len = verify_optional_sidecar_regular_len(&wal_path)?;
    let post_shm_len = verify_optional_sidecar_regular_len(&shm_path)?;
    let post_journal_len = verify_optional_sidecar_regular_len(&journal_path)?;
    if post_journal_len.is_some_and(|n| n > 0)
        || (has_shm && (post_shm_len.is_none() || post_wal_len.is_none()))
        || (post_wal_len.is_some_and(|n| n > 0) && post_shm_len.is_none())
        || (post_wal_len.is_none() && post_shm_len.is_some())
        || (post_wal_len.is_some() && post_journal_len.is_some())
    {
        return Err(StoreError::SourceChangedDuringRead {
            path: path.to_path_buf(),
        });
    }

    if has_shm {
        if let Some(timeout) = live_wal_busy_timeout {
            connection
                .busy_timeout(timeout)
                .map_err(|source| StoreError::Sqlite {
                    path: path.to_path_buf(),
                    source,
                })?;
        }
    }
    // Force all ephemeral B-trees (`GROUP BY`, subqueries) and `ORDER BY`
    // VdbeSorter runs strictly into memory (`temp_store = MEMORY`, verified == 2)
    // with zero worker threads and bounded page cache before any query executes.
    connection
        .execute_batch(
            "PRAGMA query_only = ON; \
             PRAGMA temp_store = MEMORY; \
             PRAGMA cache_size = -16384; \
             PRAGMA mmap_size = 0; \
             PRAGMA threads = 0; \
             BEGIN;",
        )
        .map_err(|source| StoreError::Sqlite {
            path: path.to_path_buf(),
            source,
        })?;
    let temp_store_mode: i64 = connection
        .query_row("PRAGMA temp_store;", [], |r| r.get(0))
        .map_err(|source| StoreError::Sqlite {
            path: path.to_path_buf(),
            source,
        })?;
    if temp_store_mode != 2 {
        let _ = connection.execute_batch("COMMIT;");
        return Err(StoreError::Sqlite {
            path: path.to_path_buf(),
            source: rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY),
                Some("failed to enforce PRAGMA temp_store = MEMORY".to_owned()),
            ),
        });
    }
    Ok(connection)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_session_segment_rejects_traversal_separators_and_controls() {
        assert!(is_safe_session_segment(
            "00000000-0000-4000-8000-000000000001",
            256,
            true
        ));
        assert!(!is_safe_session_segment("", 256, true));
        assert!(!is_safe_session_segment(".", 256, true));
        assert!(!is_safe_session_segment("..", 256, true));
        assert!(!is_safe_session_segment("a/b", 256, true));
        assert!(!is_safe_session_segment(r"a\b", 256, true));
        assert!(!is_safe_session_segment("a:b", 256, true));
        assert!(is_safe_session_segment("a:b", 256, false));
        assert!(!is_safe_session_segment("abc\n", 256, false));
        assert!(!is_safe_session_segment("abcd", 3, false));
    }

    #[test]
    fn open_regular_nofollow_rejects_directories_on_all_platforms() {
        let dir = tempfile::tempdir().unwrap();
        let subdir = dir.path().join("sub");
        fs::create_dir_all(&subdir).unwrap();
        assert!(matches!(
            open_regular_nofollow(&subdir),
            Err(StoreError::UnsafeSource { .. })
        ));
        assert!(matches!(
            open_regular_handle_nofollow(&subdir),
            Err(StoreError::UnsafeSource { .. })
        ));
    }

    #[test]
    fn closed_wal_database_open_creates_no_sidecars_and_live_wal_supports_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("closed.sqlite");
        {
            let writer = Connection::open(&db).unwrap();
            writer
                .execute_batch(
                    "PRAGMA journal_mode = WAL;
                     CREATE TABLE t (k INTEGER PRIMARY KEY, v INTEGER);
                     INSERT INTO t (k, v) VALUES (1, 42);",
                )
                .unwrap();
        }
        assert!(!dir.path().join("closed.sqlite-wal").exists());
        let reader = open_readonly_wal_sqlite(&db).unwrap();
        assert!(table_exists(&reader, "t", &db).unwrap());
        let val: i64 = reader
            .query_row("SELECT v FROM t WHERE k = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(val, 42);
        drop(reader);
        assert!(!dir.path().join("closed.sqlite-wal").exists());
        assert!(!dir.path().join("closed.sqlite-shm").exists());

        let writer = Connection::open(&db).unwrap();
        writer
            .execute_batch(
                "PRAGMA wal_autocheckpoint = 0;
                 INSERT INTO t (k, v) VALUES (2, 99);",
            )
            .unwrap();
        assert!(dir.path().join("closed.sqlite-wal").exists());
        let live_reader =
            open_readonly_wal_sqlite_with_timeout(&db, Some(Duration::from_millis(250))).unwrap();
        let val2: i64 = live_reader
            .query_row("SELECT v FROM t WHERE k = 2", [], |r| r.get(0))
            .unwrap();
        assert_eq!(val2, 99);
        drop(live_reader);
        drop(writer);
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_nofollow_and_sqlite_sidecar_checks_reject_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let real = root.join("real.txt");
        fs::write(&real, b"ok").unwrap();
        let link = root.join("link.txt");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(path_has_symlink(&link));
        assert!(!path_has_symlink(&real));
        assert!(matches!(
            open_regular_nofollow(&link),
            Err(StoreError::UnsafeSource { .. })
        ));
        assert!(open_regular_nofollow(&real).is_ok());

        let db = root.join("sidecar.sqlite");
        {
            let writer = Connection::open(&db).unwrap();
            writer
                .execute_batch("CREATE TABLE t (k INTEGER PRIMARY KEY);")
                .unwrap();
        }
        for suffix in ["-wal", "-shm", "-journal"] {
            let sidecar = sidecar_path(&db, suffix);
            std::os::unix::fs::symlink(&real, &sidecar).unwrap();
            assert!(
                matches!(
                    open_readonly_wal_sqlite(&db),
                    Err(StoreError::UnsafeSource { .. })
                ),
                "must refuse symlinked {suffix}"
            );
            fs::remove_file(&sidecar).unwrap();
        }
    }

    #[test]
    fn windows_reparse_point_attribute_bit_detection() {
        assert!(has_windows_reparse_point_attribute(0x0400));
        assert!(has_windows_reparse_point_attribute(0x0410));
        assert!(!has_windows_reparse_point_attribute(0x0080));
        assert!(!has_windows_reparse_point_attribute(0x0020));
        assert!(!has_windows_reparse_point_attribute(0));
    }

    #[cfg(windows)]
    #[test]
    fn windows_junction_reparse_point_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target_dir");
        fs::create_dir_all(&target).unwrap();
        let junction = dir.path().join("junction_dir");
        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(
            status.success(),
            "mklink /J should succeed without elevation"
        );
        let meta = fs::symlink_metadata(&junction).unwrap();
        assert!(is_symlink_or_reparse_point(&meta));
        assert!(path_has_symlink(&junction));
        assert!(matches!(
            open_regular_nofollow(&junction),
            Err(StoreError::UnsafeSource { .. })
        ));
        assert!(matches!(
            open_regular_handle_nofollow(&junction),
            Err(StoreError::UnsafeSource { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_nofollow_rejects_writerless_fifo_without_blocking() {
        use std::io::Read as _;
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let fifo = root.join("writerless.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo must succeed");
        let started = std::time::Instant::now();
        assert!(matches!(
            open_regular_nofollow(&fifo),
            Err(StoreError::UnsafeSource { .. })
        ));
        // Also exercise the post-stat handle-open path directly to simulate a
        // regular file raced to a writerless FIFO between stat and open().
        assert!(matches!(
            open_regular_handle_nofollow(&fifo),
            Err(StoreError::UnsafeSource { .. })
        ));
        let raw_fifo = open_nofollow_raw(&fifo).unwrap();
        assert!(!raw_fifo.metadata().unwrap().is_file());
        drop(raw_fifo);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "FIFO rejection must not block waiting for a writer"
        );

        let regular = root.join("regular.txt");
        fs::write(&regular, b"hello regular").unwrap();
        let mut opened = open_regular_nofollow(&regular).unwrap();
        let mut contents = String::new();
        opened.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "hello regular");
    }

    #[test]
    fn non_notfound_sidecar_stat_error_propagates_as_io_error() {
        let err = verify_optional_sidecar_regular_len(Path::new("bad\0sidecar-shm"))
            .expect_err("non-NotFound stat failure on -shm must return StoreError::Io");
        assert!(matches!(err, StoreError::Io { .. }));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn missing_shm_nonempty_wal_and_hot_journal_refuse_without_touching_disk_while_zero_wal_and_copied_shm_read(
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        fs::create_dir_all(&store).unwrap();
        let seed_db = dir.path().join("seed.sqlite");
        let writer = Connection::open(&seed_db).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA wal_autocheckpoint = 0;
                 CREATE TABLE t (k INTEGER PRIMARY KEY, v TEXT NOT NULL);
                 INSERT INTO t (k, v) VALUES (1, 'committed_before_wal');",
            )
            .unwrap();
        writer
            .execute("INSERT INTO t (k, v) VALUES (2, 'uncheckpointed_wal');", [])
            .unwrap();
        let db_bytes = fs::read(&seed_db).unwrap();
        let wal_bytes = fs::read(sidecar_path(&seed_db, "-wal")).unwrap();
        assert!(!wal_bytes.is_empty());
        drop(writer);

        // 1) Copied DB + non-empty WAL with MISSING `-shm`: must refuse before
        //    `sqlite3_open_v2` without creating `-shm` (not even transiently,
        //    proven by keeping directory `mtime` pinned at 2020-01-01!).
        let missing_shm_dir = store.join("missing_shm");
        fs::create_dir_all(&missing_shm_dir).unwrap();
        let missing_shm_db = missing_shm_dir.join("session.sqlite");
        fs::write(&missing_shm_db, &db_bytes).unwrap();
        fs::write(sidecar_path(&missing_shm_db, "-wal"), &wal_bytes).unwrap();

        let historical = std::time::UNIX_EPOCH + Duration::from_secs(1_577_836_800); // 2020-01-01
        if let Ok(dir_handle) = File::open(&missing_shm_dir) {
            let _ = dir_handle.set_modified(historical);
        }
        let mtime_before = fs::symlink_metadata(&missing_shm_dir)
            .unwrap()
            .modified()
            .unwrap();

        let err = open_readonly_wal_sqlite(&missing_shm_db)
            .expect_err("non-empty -wal without -shm must refuse without creating -shm");
        assert!(matches!(
            err,
            StoreError::Sqlite {
                source: rusqlite::Error::SqliteFailure(ffi_err, _),
                ..
            } if ffi_err.extended_code == rusqlite::ffi::SQLITE_READONLY_CANTINIT
        ));
        assert!(!sidecar_path(&missing_shm_db, "-shm").exists());
        let mtime_after = fs::symlink_metadata(&missing_shm_dir)
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(
            mtime_before, mtime_after,
            "directory mtime must remain untouched (proving zero transient -shm create+unlink)"
        );

        // 2) Copied DB + non-empty WAL + 0-byte writable `-shm` (no live writer):
        //    `?mode=ro&readonly_shm=1` reads all WAL frames via in-memory WAL-index
        //    and leaves the 0-byte `-shm` completely unextended (`len == 0`)!
        let zero_shm_dir = store.join("zero_shm");
        fs::create_dir_all(&zero_shm_dir).unwrap();
        let zero_shm_db = zero_shm_dir.join("session.sqlite");
        fs::write(&zero_shm_db, &db_bytes).unwrap();
        fs::write(sidecar_path(&zero_shm_db, "-wal"), &wal_bytes).unwrap();
        let zero_shm_path = sidecar_path(&zero_shm_db, "-shm");
        fs::write(&zero_shm_path, b"").unwrap();
        let copied_reader = open_readonly_wal_sqlite(&zero_shm_db).unwrap();
        let temp_mode: i64 = copied_reader
            .query_row("PRAGMA temp_store;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(temp_mode, 2, "temp_store must be MEMORY (2)");
        let wal_val: String = copied_reader
            .query_row("SELECT v FROM t WHERE k = 2", [], |r| r.get(0))
            .unwrap();
        assert_eq!(wal_val, "uncheckpointed_wal");
        drop(copied_reader);
        assert_eq!(
            fs::symlink_metadata(&zero_shm_path).unwrap().len(),
            0,
            "readonly_shm=1 must never extend or write to a 0-byte -shm file"
        );

        // 3) Clean DB + 0-byte `-wal` without `-shm` (e.g. `SQLITE_FCNTL_PERSIST_WAL`):
        //    opens via `?immutable=1` and creates zero `-shm`!
        let empty_wal_dir = store.join("empty_wal");
        fs::create_dir_all(&empty_wal_dir).unwrap();
        let empty_wal_db = empty_wal_dir.join("session.sqlite");
        fs::copy(&seed_db, &empty_wal_db).unwrap();
        fs::write(sidecar_path(&empty_wal_db, "-wal"), b"").unwrap();
        let ew_reader = open_readonly_wal_sqlite(&empty_wal_db).unwrap();
        let count: i64 = ew_reader
            .query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2);
        drop(ew_reader);
        assert!(!sidecar_path(&empty_wal_db, "-shm").exists());

        // 4) Orphaned `-shm` with MISSING `-wal` (`wal_len == None && shm_len == Some(_)`):
        //    must refuse before `sqlite3_open_v2` so `sqlite3WalOpen` never synthesizes
        //    a 0-byte `-wal` on disk and `?immutable=1` is never taken when `-shm` exists!
        let orphan_shm_dir = store.join("orphan_shm");
        fs::create_dir_all(&orphan_shm_dir).unwrap();
        let orphan_shm_db = orphan_shm_dir.join("session.sqlite");
        fs::copy(&seed_db, &orphan_shm_db).unwrap();
        fs::write(sidecar_path(&orphan_shm_db, "-shm"), vec![0_u8; 32_768]).unwrap();
        if let Ok(dh) = File::open(&orphan_shm_dir) {
            let _ = dh.set_modified(historical);
        }
        let orphan_mtime_before = fs::symlink_metadata(&orphan_shm_dir)
            .unwrap()
            .modified()
            .unwrap();
        let orphan_err = open_readonly_wal_sqlite(&orphan_shm_db)
            .expect_err("orphaned -shm without -wal must refuse without creating -wal");
        assert!(matches!(
            orphan_err,
            StoreError::Sqlite {
                source: rusqlite::Error::SqliteFailure(ffi_err, _),
                ..
            } if ffi_err.extended_code == rusqlite::ffi::SQLITE_READONLY_CANTINIT
        ));
        assert!(!sidecar_path(&orphan_shm_db, "-wal").exists());
        assert_eq!(
            fs::symlink_metadata(&orphan_shm_dir)
                .unwrap()
                .modified()
                .unwrap(),
            orphan_mtime_before
        );

        // 5) Live WAL writer right after `PRAGMA wal_checkpoint(TRUNCATE);`
        //    (`-wal` is 0 bytes while `-shm` is 32,768 bytes!):
        //    reader MUST take `?mode=ro&readonly_shm=1` (NOT `?immutable=1`) and
        //    hold a locked, consistent pre-commit snapshot while the live writer
        //    commits new mutations concurrently!
        let live_trunc_dir = store.join("live_truncated_wal");
        fs::create_dir_all(&live_trunc_dir).unwrap();
        let live_trunc_db = live_trunc_dir.join("live.sqlite");
        let live_writer = Connection::open(&live_trunc_db).unwrap();
        live_writer
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE snap (k INTEGER PRIMARY KEY, v TEXT NOT NULL);
                 INSERT INTO snap (k, v) VALUES (1, 'before_truncate_checkpoint');
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )
            .unwrap();
        assert_eq!(
            fs::symlink_metadata(sidecar_path(&live_trunc_db, "-wal"))
                .unwrap()
                .len(),
            0,
            "TRUNCATE checkpoint leaves a 0-byte -wal alongside live -shm"
        );
        assert!(
            fs::symlink_metadata(sidecar_path(&live_trunc_db, "-shm"))
                .unwrap()
                .len()
                >= 32_768
        );

        let snap_reader =
            open_readonly_wal_sqlite_with_timeout(&live_trunc_db, Some(Duration::from_millis(250)))
                .unwrap();
        let v_initial: String = snap_reader
            .query_row("SELECT v FROM snap WHERE k = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v_initial, "before_truncate_checkpoint");

        // Live writer mutates row 1 and inserts row 2 while `snap_reader` holds its snapshot:
        live_writer
            .execute_batch(
                "BEGIN IMMEDIATE;
                 UPDATE snap SET v = 'mutated_during_reader_snapshot' WHERE k = 1;
                 INSERT INTO snap (k, v) VALUES (2, 'inserted_after_truncate');
                 COMMIT;",
            )
            .unwrap();

        // `snap_reader` MUST still observe its isolated pre-commit snapshot without corruption:
        let snap_count: i64 = snap_reader
            .query_row("SELECT COUNT(*) FROM snap", [], |r| r.get(0))
            .unwrap();
        let snap_v1: String = snap_reader
            .query_row("SELECT v FROM snap WHERE k = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(snap_count, 1);
        assert_eq!(snap_v1, "before_truncate_checkpoint");
        let _ = snap_reader.execute_batch("COMMIT;");
        drop(snap_reader);

        // A fresh reader after snapshot release observes the writer's committed state:
        let fresh_reader =
            open_readonly_wal_sqlite_with_timeout(&live_trunc_db, Some(Duration::from_millis(250)))
                .unwrap();
        let fresh_count: i64 = fresh_reader
            .query_row("SELECT COUNT(*) FROM snap", [], |r| r.get(0))
            .unwrap();
        let fresh_v1: String = fresh_reader
            .query_row("SELECT v FROM snap WHERE k = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(fresh_count, 2);
        assert_eq!(fresh_v1, "mutated_during_reader_snapshot");
        let _ = fresh_reader.execute_batch("COMMIT;");
        drop(fresh_reader);
        drop(live_writer);
    }

    #[cfg(unix)]
    #[test]
    fn non_notfound_shm_stat_error_fails_open_readonly_wal_sqlite() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        // 246 + 7 = 253 bytes <= NAME_MAX (255), so the database leaf is valid,
        // while `<leaf>-shm` is 257 bytes > NAME_MAX and fails symlink_metadata
        // with ENAMETOOLONG (a non-NotFound OS error).
        let seed_db = root.join("seed.sqlite");
        {
            let writer = Connection::open(&seed_db).unwrap();
            writer
                .execute_batch("CREATE TABLE t (k INTEGER PRIMARY KEY);")
                .unwrap();
        }
        let long_name = format!("{}.sqlite", "a".repeat(246));
        let long_db = root.join(&long_name);
        fs::rename(&seed_db, &long_db).unwrap();
        let expected_shm = format!("{long_name}-shm");
        let err = open_readonly_wal_sqlite(&long_db)
            .expect_err("ENAMETOOLONG on -shm sidecar stat must fail SQLite open");
        match err {
            StoreError::Io { path, source } => {
                assert_ne!(source.kind(), std::io::ErrorKind::NotFound);
                assert_eq!(
                    path.file_name().and_then(|n| n.to_str()),
                    Some(expected_shm.as_str())
                );
            }
            other => panic!("expected StoreError::Io on -shm sidecar stat, got {other:?}"),
        }
    }
}
