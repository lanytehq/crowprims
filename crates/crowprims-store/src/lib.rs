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

/// Perform a raw no-follow read open without post-open handle type filtering.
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
        .custom_flags(libc::O_NOFOLLOW)
        .open(path);
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT opens a planted final reparse point itself
        // so handle metadata verification can detect and reject it.
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x0020_0000)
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
    #[cfg(unix)]
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000) | FILE_FLAG_BACKUP_SEMANTICS (0x0200_0000)
        // opens planted reparse points (including directory junctions/symlinks) and
        // raced directories as handles rather than following or failing with
        // ERROR_ACCESS_DENIED, so handle metadata verification rejects them as UnsafeSource.
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x0020_0000 | 0x0200_0000)
            .open(path)
    };
    #[cfg(not(any(unix, windows)))]
    let file = File::open(path);

    let opened = file.map_err(|source| {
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
    })?;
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
/// either absent (`NotFound`) or a regular non-symlink/non-reparse file.
fn verify_optional_sidecar_regular(sidecar: &Path) -> Result<bool, StoreError> {
    match fs::symlink_metadata(sidecar) {
        Ok(meta) => {
            if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
                Err(StoreError::UnsafeSource {
                    path: sidecar.to_path_buf(),
                })
            } else {
                Ok(true)
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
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
    uri.push_str("?immutable=1");
    uri
}

fn sqlite_immutable_file_uri(path: &Path) -> Result<String, StoreError> {
    let Some(raw) = path.to_str() else {
        return Err(StoreError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "SQLite path is not valid UTF-8",
            ),
        });
    };
    Ok(format_sqlite_immutable_uri_str(raw, cfg!(windows)))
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
    let _ = verify_optional_sidecar_regular(&shm_path)?;
    let _ = verify_optional_sidecar_regular(&journal_path)?;
    let wal_present = verify_optional_sidecar_regular(&wal_path)?;

    let connection = if wal_present {
        Connection::open_with_flags(
            &open_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
    } else {
        let uri = sqlite_immutable_file_uri(&open_path)?;
        Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
    }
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
    let _ = verify_optional_sidecar_regular(&wal_path)?;
    let _ = verify_optional_sidecar_regular(&shm_path)?;
    let _ = verify_optional_sidecar_regular(&journal_path)?;

    if wal_present {
        if let Some(timeout) = live_wal_busy_timeout {
            connection
                .busy_timeout(timeout)
                .map_err(|source| StoreError::Sqlite {
                    path: path.to_path_buf(),
                    source,
                })?;
        }
    }
    connection
        .execute_batch("PRAGMA query_only = ON; BEGIN;")
        .map_err(|source| StoreError::Sqlite {
            path: path.to_path_buf(),
            source,
        })?;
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
        let err = verify_optional_sidecar_regular(Path::new("bad\0sidecar-shm"))
            .expect_err("non-NotFound stat failure on -shm must return StoreError::Io");
        assert!(matches!(err, StoreError::Io { .. }));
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
