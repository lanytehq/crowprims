//! RFC 6455 WebSocket-over-UDS and NDJSON framing primitives for `crowprims-controllers`,
//! plus `sha2`-backed FIPS 180-4 SHA-256 digest calculation (`SEM-C02`).

use std::any::Any;
use std::cell::Cell;
use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

thread_local! {
    static ACTIVE_WS_READ_DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
}

struct WsReadDeadlineGuard {
    prev: Option<Instant>,
}

impl WsReadDeadlineGuard {
    fn set(deadline: Option<Instant>) -> Self {
        let prev = ACTIVE_WS_READ_DEADLINE.with(|cell| cell.replace(deadline));
        Self { prev }
    }
}

impl Drop for WsReadDeadlineGuard {
    fn drop(&mut self) {
        ACTIVE_WS_READ_DEADLINE.with(|cell| cell.set(self.prev));
    }
}

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Maximum frame payload size accepted or emitted by the controller (`1 MiB`).
pub const MAX_FRAME_BYTES: usize = 1_048_576;

/// Maximum length of a single HTTP upgrade header line (`8 KiB`).
pub const MAX_HTTP_HEADER_LINE_BYTES: usize = 8_192;

/// Maximum number of HTTP upgrade header lines accepted (`64`).
pub const MAX_HTTP_HEADER_LINES: usize = 64;

/// Maximum consecutive WebSocket control frames (`Ping` / `Pong`) tolerated while
/// reading a single application text message (`8`).
pub const MAX_WS_CONTROL_FRAMES_PER_MESSAGE: usize = 8;

/// Maximum WebSocket continuation frames (`opcode = 0x0`) tolerated while
/// reassembling a single fragmented text message (`64`).
pub const MAX_WS_CONTINUATION_FRAMES_PER_MESSAGE: usize = 64;

/// Computes the lowercase hex FIPS 180-4 SHA-256 digest of `data` using `sha2`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Returns `true` if `s` is a valid 64-character lowercase hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Streams and computes the lowercase hex SHA-256 digest of the canonical regular
/// executable file at `executable_path`.
///
/// Symlinks are resolved via [`std::fs::canonicalize`], and the opened descriptor is
/// checked via `fstat` (`File::metadata`) to ensure it refers to a regular file
/// (rejecting directories, FIFOs, sockets, and device nodes).
///
/// # Errors
///
/// Returns an [`io::Error`] if `executable_path` cannot be canonicalized or opened,
/// does not refer to a regular file, or encounters an I/O read failure.
pub fn measure_executable_sha256(executable_path: &Path) -> io::Result<String> {
    let canonical = std::fs::canonicalize(executable_path)?;
    let pre_meta = std::fs::symlink_metadata(&canonical)?;
    if !pre_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "runtime executable path does not refer to a regular file: {}",
                canonical.display()
            ),
        ));
    }
    #[cfg(target_os = "macos")]
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(0x0004 | 0x0100) // O_NONBLOCK | O_NOFOLLOW on Darwin
        .open(&canonical)?;
    #[cfg(target_os = "linux")]
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(0o4000 | 0o400000) // O_NONBLOCK | O_NOFOLLOW on Linux
        .open(&canonical)?;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let mut file = std::fs::File::open(&canonical)?;

    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "runtime executable path does not refer to a regular file: {}",
                canonical.display()
            ),
        ));
    }
    #[cfg(unix)]
    if (meta.dev(), meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "runtime executable inode changed during open: {}",
                canonical.display()
            ),
        ));
    }
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 65_536];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

/// Fills `buf` from the OS CSPRNG (`/dev/urandom` on Unix), failing closed with an
/// explicit [`io::Error`] if OS randomness is unavailable.
///
/// # Errors
///
/// Returns an [`io::Error`] if reading from the OS CSPRNG fails.
pub fn fill_os_random(buf: &mut [u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut f = std::fs::File::open("/dev/urandom")?;
        f.read_exact(buf)
    }
    #[cfg(not(unix))]
    {
        let _ = buf;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "OS CSPRNG (/dev/urandom) requires a Unix target",
        ))
    }
}

/// Generates a fresh 16-byte Base64-encoded RFC 6455 `Sec-WebSocket-Key` nonce
/// from the OS CSPRNG.
///
/// # Errors
///
/// Returns an [`io::Error`] if OS randomness cannot be read.
pub fn generate_ws_nonce() -> io::Result<String> {
    let mut nonce = [0u8; 16];
    fill_os_random(&mut nonce)?;
    Ok(base64_encode(&nonce))
}

/// Generates a fresh 4-byte RFC 6455 client frame masking key from the OS CSPRNG.
///
/// # Errors
///
/// Returns an [`io::Error`] if OS randomness cannot be read.
pub fn generate_mask_key() -> io::Result<[u8; 4]> {
    let mut key = [0u8; 4];
    fill_os_random(&mut key)?;
    Ok(key)
}

#[allow(
    unknown_lints,
    clippy::many_single_char_names,
    clippy::chunks_exact_to_as_chunks
)]
fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((triple >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((triple >> 6) & 0x3f) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(triple & 0x3f) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Reads a single `\n`-delimited line while bounding memory allocation to `max_bytes + 1`.
///
/// # Errors
///
/// Returns `UnexpectedEof` if 0 bytes are read, or `InvalidData` if the line exceeds
/// `max_bytes` before `\n` or contains invalid UTF-8.
pub fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<String> {
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    let n = reader
        .take((max_bytes as u64).saturating_add(1))
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "EOF reading line",
        ));
    }
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "line exceeds maximum byte bound",
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid UTF-8: {e}")))
}

/// Writes `buf` to `writer` while tracking whether any bytes were written before an error.
fn write_all_tracked<W: Write + ?Sized>(
    writer: &mut W,
    mut buf: &[u8],
) -> Result<(), (io::Error, bool)> {
    let mut any_written = false;
    while !buf.is_empty() {
        match writer.write(buf) {
            Ok(0) => {
                return Err((
                    io::Error::new(io::ErrorKind::WriteZero, "failed to write whole buffer"),
                    any_written,
                ));
            }
            Ok(n) => {
                any_written = true;
                buf = &buf[n..];
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err((e, any_written)),
        }
    }
    writer.flush().map_err(|e| (e, any_written))
}

/// Computes the RFC 6455 `Sec-WebSocket-Accept` header value for `sec_websocket_key`.
#[must_use]
pub fn sec_websocket_accept(sec_websocket_key: &str) -> String {
    let mut input = String::with_capacity(sec_websocket_key.len() + WS_GUID.len());
    input.push_str(sec_websocket_key.trim());
    input.push_str(WS_GUID);
    let digest = sha1_bytes(input.as_bytes());
    base64_encode(&digest)
}

/// Performs the client-side RFC 6455 HTTP/1.1 Upgrade handshake over `reader`/`writer`.
///
/// # Errors
///
/// Returns an [`io::Error`] if the peer does not respond with `101` and the
/// matching `Sec-WebSocket-Accept` header within [`MAX_HTTP_HEADER_LINES`].
pub fn client_handshake<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    sec_key: &str,
) -> io::Result<()> {
    let req = format!(
        "GET / HTTP/1.1\r\n\
         Host: localhost\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {sec_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    writer.write_all(req.as_bytes())?;
    writer.flush()?;

    let status_line = read_bounded_line(reader, MAX_HTTP_HEADER_LINE_BYTES)?;
    if !status_line.starts_with("HTTP/1.1 101") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected WebSocket upgrade status: {}",
                status_line.trim()
            ),
        ));
    }

    let expected_accept = sec_websocket_accept(sec_key);
    let mut accept_matched = false;
    let mut lines_read = 0usize;
    loop {
        if lines_read >= MAX_HTTP_HEADER_LINES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket upgrade response exceeded MAX_HTTP_HEADER_LINES",
            ));
        }
        let line = read_bounded_line(reader, MAX_HTTP_HEADER_LINE_BYTES)?;
        lines_read += 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("sec-websocket-accept")
                && val.trim() == expected_accept
            {
                accept_matched = true;
            }
        }
    }

    if !accept_matched {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing or invalid Sec-WebSocket-Accept header",
        ));
    }
    Ok(())
}

/// Performs the server-side RFC 6455 HTTP/1.1 Upgrade handshake over `reader`/`writer`
/// (used by deterministic fake-peer tests).
///
/// # Errors
///
/// Returns an [`io::Error`] if the client request is missing `Sec-WebSocket-Key`.
pub fn server_handshake<R: BufRead, W: Write>(reader: &mut R, writer: &mut W) -> io::Result<()> {
    let mut sec_key: Option<String> = None;
    let mut lines_read = 0usize;
    loop {
        if lines_read >= MAX_HTTP_HEADER_LINES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket upgrade request exceeded MAX_HTTP_HEADER_LINES",
            ));
        }
        let line = read_bounded_line(reader, MAX_HTTP_HEADER_LINE_BYTES)?;
        lines_read += 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("sec-websocket-key") {
                sec_key = Some(val.trim().to_string());
            }
        }
    }
    let key = sec_key
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing Sec-WebSocket-Key"))?;
    let accept = sec_websocket_accept(&key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    writer.write_all(resp.as_bytes())?;
    writer.flush()
}

fn encode_masked_client_frame(
    opcode: u8,
    payload: &[u8],
    mask_key: [u8; 4],
) -> io::Result<Vec<u8>> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "WebSocket frame exceeds MAX_FRAME_BYTES",
        ));
    }
    let mut buf = Vec::with_capacity(14 + payload.len());
    buf.push(0x80 | (opcode & 0x0f));
    if payload.len() < 126 {
        #[allow(clippy::cast_possible_truncation)]
        buf.push(0x80 | (payload.len() as u8));
    } else if let Ok(len16) = u16::try_from(payload.len()) {
        buf.push(0x80 | 0x7e);
        buf.extend_from_slice(&len16.to_be_bytes());
    } else {
        buf.push(0x80 | 0x7f);
        let len64 = payload.len() as u64;
        buf.extend_from_slice(&len64.to_be_bytes());
    }
    buf.extend_from_slice(&mask_key);
    for (i, &b) in payload.iter().enumerate() {
        buf.push(b ^ mask_key[i & 3]);
    }
    Ok(buf)
}

/// Writes a masked RFC 6455 client text frame (`FIN=1`, `opcode=0x1`, `MASK=1`).
///
/// # Errors
///
/// Returns an [`io::Error`] if writing to `writer` fails or `text` exceeds [`MAX_FRAME_BYTES`].
pub fn write_client_text_frame<W: Write + ?Sized>(
    writer: &mut W,
    text: &str,
    mask_key: [u8; 4],
) -> io::Result<()> {
    let frame = encode_masked_client_frame(0x1, text.as_bytes(), mask_key)?;
    writer.write_all(&frame)?;
    writer.flush()
}

/// Writes an unmasked RFC 6455 server frame (`FIN`, `opcode`, `MASK=0`).
///
/// # Errors
///
/// Returns an [`io::Error`] if writing to `writer` fails.
pub fn write_server_frame<W: Write + ?Sized>(
    writer: &mut W,
    fin: bool,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(10 + payload.len());
    buf.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0f));
    if payload.len() < 126 {
        #[allow(clippy::cast_possible_truncation)]
        buf.push(payload.len() as u8);
    } else if let Ok(len16) = u16::try_from(payload.len()) {
        buf.push(126);
        buf.extend_from_slice(&len16.to_be_bytes());
    } else {
        buf.push(127);
        let len64 = payload.len() as u64;
        buf.extend_from_slice(&len64.to_be_bytes());
    }
    buf.extend_from_slice(payload);
    writer.write_all(&buf)?;
    writer.flush()
}

/// Writes an unmasked RFC 6455 server text frame (`FIN=1`, `opcode=0x1`, `MASK=0`).
///
/// # Errors
///
/// Returns an [`io::Error`] if writing to `writer` fails.
pub fn write_server_text_frame<W: Write + ?Sized>(writer: &mut W, text: &str) -> io::Result<()> {
    write_server_frame(writer, true, 0x1, text.as_bytes())
}

/// Decoded low-level RFC 6455 WebSocket frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawWsFrame {
    /// `FIN` bit (`true` if final fragment).
    pub fin: bool,
    /// 4-bit RFC 6455 opcode (`0x0` continuation, `0x1` text, `0x8` close, `0x9` ping, `0xA` pong).
    pub opcode: u8,
    /// `MASK` bit (`true` if client-to-server masked).
    pub masked: bool,
    /// Unmasked frame payload bytes.
    pub payload: Vec<u8>,
}

/// Reads and unmasks a single RFC 6455 frame from `reader`, validating `RSV == 0`,
/// control-frame bounds, and minimal length encodings.
///
/// # Errors
///
/// Returns an [`io::Error`] on EOF, malformed framing, or payload exceeding [`MAX_FRAME_BYTES`].
pub fn read_raw_ws_frame<R: Read + ?Sized>(reader: &mut R) -> io::Result<RawWsFrame> {
    read_raw_ws_frame_tracked(reader, None).map_err(|(e, _)| e)
}

fn read_exact_until<R: Read + ?Sized>(
    reader: &mut R,
    mut buf: &mut [u8],
    deadline: Option<Instant>,
    any_consumed: &mut bool,
) -> Result<(), io::Error> {
    while !buf.is_empty() {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "WebSocket frame read deadline exceeded",
            ));
        }
        match reader.read(buf) {
            Ok(0) => {
                let msg = if *any_consumed {
                    "unexpected EOF mid-WebSocket frame"
                } else {
                    "EOF reading WebSocket header"
                };
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, msg));
            }
            Ok(n) => {
                *any_consumed = true;
                buf = &mut buf[n..];
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Reads a single RFC 6455 frame while tracking whether at least 1 byte of the frame
/// was consumed from `reader` before an error occurred (`(io::Error, any_bytes_consumed)`).
#[allow(clippy::too_many_lines)]
fn read_raw_ws_frame_tracked<R: Read + ?Sized>(
    reader: &mut R,
    deadline: Option<Instant>,
) -> Result<RawWsFrame, (io::Error, bool)> {
    let mut any_consumed = false;
    let mut hdr = [0u8; 2];
    read_exact_until(reader, &mut hdr[..1], deadline, &mut any_consumed)
        .map_err(|e| (e, any_consumed))?;
    read_exact_until(reader, &mut hdr[1..], deadline, &mut any_consumed)
        .map_err(|e| (e, any_consumed))?;
    let rsv = hdr[0] & 0x70;
    if rsv != 0 {
        return Err((
            io::Error::new(
                io::ErrorKind::InvalidData,
                "RFC 6455 non-zero RSV bits are forbidden",
            ),
            true,
        ));
    }
    let fin = (hdr[0] & 0x80) != 0;
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    let len_code = usize::from(hdr[1] & 0x7f);

    if (opcode & 0x08) != 0 && (!fin || len_code > 125) {
        return Err((
            io::Error::new(
                io::ErrorKind::InvalidData,
                "RFC 6455 control frame must not be fragmented or exceed 125 bytes",
            ),
            true,
        ));
    }

    let payload_len = match len_code.cmp(&126) {
        std::cmp::Ordering::Less => len_code,
        std::cmp::Ordering::Equal => {
            let mut ext = [0u8; 2];
            read_exact_until(reader, &mut ext, deadline, &mut any_consumed)
                .map_err(|e| (e, true))?;
            let len16 = usize::from(u16::from_be_bytes(ext));
            if len16 < 126 {
                return Err((
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "non-minimal 16-bit WebSocket payload length",
                    ),
                    true,
                ));
            }
            len16
        }
        std::cmp::Ordering::Greater => {
            let mut ext = [0u8; 8];
            read_exact_until(reader, &mut ext, deadline, &mut any_consumed)
                .map_err(|e| (e, true))?;
            let len64 = u64::from_be_bytes(ext);
            if u16::try_from(len64).is_ok() {
                return Err((
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "non-minimal 64-bit WebSocket payload length",
                    ),
                    true,
                ));
            }
            usize::try_from(len64).map_err(|_| {
                (
                    io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"),
                    true,
                )
            })?
        }
    };

    if payload_len > MAX_FRAME_BYTES {
        return Err((
            io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket frame exceeds MAX_FRAME_BYTES",
            ),
            true,
        ));
    }

    let mut mask_key = [0u8; 4];
    if masked {
        read_exact_until(reader, &mut mask_key, deadline, &mut any_consumed)
            .map_err(|e| (e, true))?;
    }
    let mut payload = vec![0u8; payload_len];
    read_exact_until(reader, &mut payload, deadline, &mut any_consumed).map_err(|e| (e, true))?;
    if deadline.is_some_and(|d| Instant::now() > d) {
        return Err((
            io::Error::new(
                io::ErrorKind::TimedOut,
                "WebSocket frame read exceeded cumulative deadline",
            ),
            true,
        ));
    }
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask_key[i & 3];
        }
    }
    Ok(RawWsFrame {
        fin,
        opcode,
        masked,
        payload,
    })
}

/// Reads the next single unfragmented RFC 6455 text frame (`FIN=1`, `opcode=0x1`, `RSV=0`)
/// from `reader` (unmasking if `MASK=1`). Rejects Ping (`0x9`), Pong (`0xA`), Binary (`0x2`),
/// or continuation frames as `InvalidData`, and treats Close (`0x8`) as `UnexpectedEof`.
///
/// # Errors
///
/// Returns an [`io::Error`] on EOF, close frame (`opcode=0x8`), non-text opcode, oversize frame, or invalid UTF-8.
pub fn read_text_frame<R: Read + ?Sized>(reader: &mut R) -> io::Result<String> {
    let frame = read_raw_ws_frame(reader)?;
    if frame.opcode == 0x8 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "received WebSocket close frame",
        ));
    }
    if frame.opcode != 0x1 || !frame.fin {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "expected unfragmented RFC 6455 text frame (opcode=0x1, fin=true), got opcode=0x{:x} fin={}",
                frame.opcode, frame.fin
            ),
        ));
    }
    String::from_utf8(frame.payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid UTF-8: {e}")))
}

fn read_server_text_message<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
) -> io::Result<String> {
    let mut fragmented: Option<Vec<u8>> = None;
    let mut control_frames = 0usize;
    let mut continuation_frames = 0usize;
    loop {
        let frame = read_raw_ws_frame(reader)?;
        if frame.masked {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RFC 6455 server-to-client frames must not be masked",
            ));
        }
        match frame.opcode {
            0x8 => {
                if let Ok(mask_key) = generate_mask_key() {
                    if let Ok(close_reply) = encode_masked_client_frame(0x8, &[], mask_key) {
                        let _ = writer.write_all(&close_reply);
                        let _ = writer.flush();
                    }
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "received WebSocket close frame",
                ));
            }
            0x9 => {
                control_frames += 1;
                if control_frames > MAX_WS_CONTROL_FRAMES_PER_MESSAGE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "excessive WebSocket control frames before text message",
                    ));
                }
                let mask_key = generate_mask_key()?;
                let pong = encode_masked_client_frame(0xA, &frame.payload, mask_key)?;
                writer.write_all(&pong)?;
                writer.flush()?;
            }
            0xA => {
                control_frames += 1;
                if control_frames > MAX_WS_CONTROL_FRAMES_PER_MESSAGE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "excessive WebSocket control frames before text message",
                    ));
                }
            }
            0x1 => {
                if fragmented.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "received new text opcode before fragmented message completed",
                    ));
                }
                if frame.fin {
                    return String::from_utf8(frame.payload).map_err(|e| {
                        io::Error::new(io::ErrorKind::InvalidData, format!("invalid UTF-8: {e}"))
                    });
                }
                fragmented = Some(frame.payload);
            }
            0x0 => {
                continuation_frames += 1;
                if continuation_frames > MAX_WS_CONTINUATION_FRAMES_PER_MESSAGE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "excessive WebSocket continuation frames",
                    ));
                }
                let Some(buf) = fragmented.as_mut() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "received continuation frame without initial text frame",
                    ));
                };
                if buf.len().saturating_add(frame.payload.len()) > MAX_FRAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reassembled WebSocket message exceeds MAX_FRAME_BYTES",
                    ));
                }
                buf.extend_from_slice(&frame.payload);
                if frame.fin {
                    let complete = fragmented.take().unwrap_or_default();
                    return String::from_utf8(complete).map_err(|e| {
                        io::Error::new(io::ErrorKind::InvalidData, format!("invalid UTF-8: {e}"))
                    });
                }
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported WebSocket opcode 0x{other:x}"),
                ));
            }
        }
    }
}

enum SocketTimeoutCtl {
    #[cfg(unix)]
    Unix {
        sock: UnixStream,
        base_timeout: Option<Duration>,
    },
    Tcp {
        sock: TcpStream,
        base_timeout: Option<Duration>,
    },
}

impl SocketTimeoutCtl {
    fn from_reader<R: 'static>(reader: &R) -> Option<Self> {
        let any = reader as &dyn Any;
        #[cfg(unix)]
        {
            if let Some(us) = any.downcast_ref::<UnixStream>() {
                let base_timeout = us.read_timeout().ok().flatten();
                if let Ok(sock) = us.try_clone() {
                    return Some(Self::Unix { sock, base_timeout });
                }
            }
            if let Some(br) = any.downcast_ref::<BufReader<UnixStream>>() {
                let us = br.get_ref();
                let base_timeout = us.read_timeout().ok().flatten();
                if let Ok(sock) = us.try_clone() {
                    return Some(Self::Unix { sock, base_timeout });
                }
            }
        }
        if let Some(ts) = any.downcast_ref::<TcpStream>() {
            let base_timeout = ts.read_timeout().ok().flatten();
            if let Ok(sock) = ts.try_clone() {
                return Some(Self::Tcp { sock, base_timeout });
            }
        }
        if let Some(br) = any.downcast_ref::<BufReader<TcpStream>>() {
            let ts = br.get_ref();
            let base_timeout = ts.read_timeout().ok().flatten();
            if let Ok(sock) = ts.try_clone() {
                return Some(Self::Tcp { sock, base_timeout });
            }
        }
        None
    }

    fn apply(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix { sock, .. } => sock.set_read_timeout(timeout),
            Self::Tcp { sock, .. } => sock.set_read_timeout(timeout),
        }
    }

    const fn base_timeout(&self) -> Option<Duration> {
        match self {
            #[cfg(unix)]
            Self::Unix { base_timeout, .. } => *base_timeout,
            Self::Tcp { base_timeout, .. } => *base_timeout,
        }
    }
}

struct SocketDeadlineReader<R> {
    inner: R,
    timeout_ctl: Option<SocketTimeoutCtl>,
    deadline_timeout_active: bool,
}

impl<R: Read + 'static> SocketDeadlineReader<R> {
    fn wrap(inner: R) -> Self {
        let timeout_ctl = SocketTimeoutCtl::from_reader(&inner);
        Self {
            inner,
            timeout_ctl,
            deadline_timeout_active: false,
        }
    }
}

impl<R: Read> Read for SocketDeadlineReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let deadline = ACTIVE_WS_READ_DEADLINE.with(Cell::get);
        if let Some(d) = deadline {
            let now = Instant::now();
            if now >= d {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "WebSocket read deadline exceeded",
                ));
            }
            if let Some(ctl) = &self.timeout_ctl {
                let rem = d
                    .saturating_duration_since(now)
                    .max(Duration::from_micros(1));
                let eff = match ctl.base_timeout() {
                    Some(base) => rem.min(base.max(Duration::from_micros(1))),
                    None => rem,
                };
                // Note: on macOS/XNU, `setsockopt(SO_RCVTIMEO)` on an `AF_UNIX` stream whose
                // peer has already closed returns `EINVAL` (`InvalidInput`) while unread bytes
                // remain in the kernel receive buffer; such a stream cannot block on `read()`.
                if let Err(e) = ctl.apply(Some(eff)) {
                    if e.kind() != io::ErrorKind::InvalidInput {
                        return Err(e);
                    }
                } else {
                    self.deadline_timeout_active = true;
                }
            }
        } else if self.deadline_timeout_active {
            if let Some(ctl) = &self.timeout_ctl {
                let _ = ctl.apply(ctl.base_timeout());
            }
            self.deadline_timeout_active = false;
        }
        let res = self.inner.read(buf);
        if self.deadline_timeout_active {
            if let Some(ctl) = &self.timeout_ctl {
                let _ = ctl.apply(ctl.base_timeout());
            }
            self.deadline_timeout_active = false;
        }
        res
    }
}

/// Duplex wire transport abstraction supporting both NDJSON (`stdio://`) and
/// RFC 6455 WebSocket text frames (`unix://`).
pub enum WireTransport {
    /// Line-delimited JSON over buffered reader + writer.
    Ndjson {
        /// Buffered input stream.
        reader: Box<dyn BufRead + Send>,
        /// Output stream.
        writer: Box<dyn Write + Send>,
    },
    /// RFC 6455 WebSocket text frames over a byte stream (`AF_UNIX` or duplex pipe).
    WebSocket {
        /// Buffered input stream (shared with upgrade handshake).
        reader: Box<dyn BufRead + Send>,
        /// Output stream.
        writer: Box<dyn Write + Send>,
    },
}

impl WireTransport {
    /// Constructs an NDJSON transport over host-supplied `reader` and `writer`.
    #[must_use]
    pub fn new_ndjson<R, W>(reader: R, writer: W) -> Self
    where
        R: BufRead + Send + 'static,
        W: Write + Send + 'static,
    {
        Self::Ndjson {
            reader: Box::new(reader),
            writer: Box::new(writer),
        }
    }

    /// Performs the RFC 6455 client HTTP Upgrade handshake over `reader` and `writer`
    /// using a fresh 16-byte OS CSPRNG nonce and returns a connected [`WireTransport::WebSocket`].
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if OS randomness or the HTTP/1.1 101 Upgrade handshake fails.
    pub fn connect_websocket<R, W>(reader: R, mut writer: W) -> io::Result<Self>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let mut buf_reader = BufReader::new(SocketDeadlineReader::wrap(reader));
        let nonce = generate_ws_nonce()?;
        client_handshake(&mut buf_reader, &mut writer, &nonce)?;
        Ok(Self::WebSocket {
            reader: Box::new(buf_reader),
            writer: Box::new(writer),
        })
    }

    /// Writes a single JSON frame (`line + '\n'` for NDJSON, masked text frame for WebSocket)
    /// and returns `(io::Error, any_bytes_written)` on failure.
    ///
    /// # Errors
    ///
    /// Returns `(io::Error, bool)` if encoding, writing, or flushing fails.
    pub fn send_frame_tracked(&mut self, json_text: &str) -> Result<(), (io::Error, bool)> {
        if json_text.len() > MAX_FRAME_BYTES {
            return Err((
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "outbound frame exceeds MAX_FRAME_BYTES",
                ),
                false,
            ));
        }
        match self {
            Self::Ndjson { writer, .. } => {
                let mut buf = Vec::with_capacity(json_text.len() + 1);
                buf.extend_from_slice(json_text.as_bytes());
                buf.push(b'\n');
                write_all_tracked(writer, &buf)
            }
            Self::WebSocket { writer, .. } => {
                let mask_key = generate_mask_key().map_err(|e| (e, false))?;
                let frame = encode_masked_client_frame(0x1, json_text.as_bytes(), mask_key)
                    .map_err(|e| (e, false))?;
                write_all_tracked(writer, &frame)
            }
        }
    }

    /// Writes a single JSON frame (`line + '\n'` for NDJSON, masked text frame for WebSocket).
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if writing or flushing fails.
    pub fn send_frame(&mut self, json_text: &str) -> io::Result<()> {
        self.send_frame_tracked(json_text).map_err(|(e, _)| e)
    }

    /// Reads the next JSON frame from the transport, bounding allocation to [`MAX_FRAME_BYTES`]
    /// and automatically handling WebSocket Ping/Pong and continuation reassembly.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] on EOF, timeout, or framing error.
    pub fn recv_frame(&mut self) -> io::Result<String> {
        match self {
            Self::Ndjson { reader, .. } => {
                let line = read_bounded_line(reader, MAX_FRAME_BYTES)?;
                Ok(line.trim_end_matches(['\r', '\n']).to_string())
            }
            Self::WebSocket { reader, writer } => read_server_text_message(reader, writer),
        }
    }

    /// Splits the transport into independent [`WireReader`] and [`WireWriter`] halves.
    #[must_use]
    pub fn into_split(self) -> (WireReader, WireWriter) {
        match self {
            Self::Ndjson { reader, writer } => (
                WireReader::Ndjson { reader },
                WireWriter::Ndjson {
                    writer,
                    corrupted: false,
                },
            ),
            Self::WebSocket { reader, writer } => (
                WireReader::WebSocket {
                    reader,
                    fragmented: None,
                    continuation_frames: 0,
                    framing_corrupted: false,
                },
                WireWriter::WebSocket {
                    writer,
                    corrupted: false,
                },
            ),
        }
    }
}

/// Output half of a [`WireTransport`].
pub enum WireWriter {
    /// NDJSON output stream.
    Ndjson {
        /// Output stream.
        writer: Box<dyn Write + Send>,
        /// Set permanently if a prior partial write left an unterminated line on the stream.
        corrupted: bool,
    },
    /// RFC 6455 WebSocket output stream.
    WebSocket {
        /// Output stream.
        writer: Box<dyn Write + Send>,
        /// Set permanently if a prior partial write left an incomplete WebSocket frame on the stream.
        corrupted: bool,
    },
}

impl WireWriter {
    /// Returns `true` if this writer uses RFC 6455 WebSocket framing.
    #[must_use]
    pub const fn is_websocket(&self) -> bool {
        matches!(self, Self::WebSocket { .. })
    }

    /// Returns `true` if a prior partial write left outbound framing incomplete.
    #[must_use]
    pub const fn is_corrupted(&self) -> bool {
        match self {
            Self::Ndjson { corrupted, .. } | Self::WebSocket { corrupted, .. } => *corrupted,
        }
    }

    /// Writes a single JSON frame and returns `(io::Error, any_bytes_written)` on failure.
    ///
    /// If a partial write writes one or more bytes without completing the frame, the writer
    /// marks itself permanently corrupted so subsequent writes fail closed before sending
    /// concatenated or misaligned frames.
    ///
    /// # Errors
    ///
    /// Returns `(io::Error, bool)` if encoding, writing, or flushing fails.
    pub fn send_frame_tracked(&mut self, json_text: &str) -> Result<(), (io::Error, bool)> {
        if self.is_corrupted() {
            return Err((
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "outbound transport framing corrupted by prior partial write",
                ),
                false,
            ));
        }
        if json_text.len() > MAX_FRAME_BYTES {
            return Err((
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "outbound frame exceeds MAX_FRAME_BYTES",
                ),
                false,
            ));
        }
        match self {
            Self::Ndjson { writer, corrupted } => {
                let mut buf = Vec::with_capacity(json_text.len() + 1);
                buf.extend_from_slice(json_text.as_bytes());
                buf.push(b'\n');
                match write_all_tracked_with_completion(writer, &buf) {
                    Ok(()) => Ok(()),
                    Err((e, any_written, all_written)) => {
                        if any_written && !all_written {
                            *corrupted = true;
                        }
                        Err((e, any_written))
                    }
                }
            }
            Self::WebSocket { writer, corrupted } => {
                let mask_key = generate_mask_key().map_err(|e| (e, false))?;
                let frame = encode_masked_client_frame(0x1, json_text.as_bytes(), mask_key)
                    .map_err(|e| (e, false))?;
                match write_all_tracked_with_completion(writer, &frame) {
                    Ok(()) => Ok(()),
                    Err((e, any_written, all_written)) => {
                        if any_written && !all_written {
                            *corrupted = true;
                        }
                        Err((e, any_written))
                    }
                }
            }
        }
    }

    /// Writes a single JSON frame.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if writing or flushing fails.
    pub fn send_frame(&mut self, json_text: &str) -> io::Result<()> {
        self.send_frame_tracked(json_text).map_err(|(e, _)| e)
    }

    fn send_ws_control_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        if let Self::WebSocket { writer, corrupted } = self {
            if *corrupted {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "outbound WebSocket framing corrupted by prior partial write",
                ));
            }
            let mask_key = generate_mask_key()?;
            let frame = encode_masked_client_frame(opcode, payload, mask_key)?;
            if let Err((e, any_written, all_written)) =
                write_all_tracked_with_completion(writer, &frame)
            {
                if any_written && !all_written {
                    *corrupted = true;
                }
                return Err(e);
            }
        }
        Ok(())
    }
}

fn write_all_tracked_with_completion<W: Write + ?Sized>(
    writer: &mut W,
    mut buf: &[u8],
) -> Result<(), (io::Error, bool, bool)> {
    let mut any_written = false;
    while !buf.is_empty() {
        match writer.write(buf) {
            Ok(0) => {
                return Err((
                    io::Error::new(io::ErrorKind::WriteZero, "failed to write whole buffer"),
                    any_written,
                    false,
                ));
            }
            Ok(n) => {
                any_written = true;
                buf = &buf[n..];
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err((e, any_written, false)),
        }
    }
    writer.flush().map_err(|e| (e, any_written, true))
}

/// Input half of a [`WireTransport`].
pub enum WireReader {
    /// NDJSON input stream.
    Ndjson {
        /// Buffered input stream.
        reader: Box<dyn BufRead + Send>,
    },
    /// RFC 6455 WebSocket input stream.
    WebSocket {
        /// Buffered input stream.
        reader: Box<dyn BufRead + Send>,
        /// In-progress fragmented text message buffer preserved across clean inter-fragment timeouts.
        fragmented: Option<Vec<u8>>,
        /// Number of continuation frames consumed so far for `fragmented`.
        continuation_frames: usize,
        /// Set permanently if a read fails mid-frame or encounters malformed RFC 6455 framing.
        framing_corrupted: bool,
    },
}

impl WireReader {
    /// Returns `true` if WebSocket stream framing has been permanently desynchronized.
    #[must_use]
    pub const fn is_framing_corrupted(&self) -> bool {
        match self {
            Self::Ndjson { .. } => false,
            Self::WebSocket {
                framing_corrupted, ..
            } => *framing_corrupted,
        }
    }

    /// Reads the next JSON frame from the input stream without an explicit deadline,
    /// locking `writer_mutex` only when a WebSocket Ping/Close control frame requires an
    /// immediate reply.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] on EOF, timeout, or framing error.
    pub fn recv_frame(
        &mut self,
        writer_mutex: &std::sync::Mutex<WireWriter>,
    ) -> io::Result<String> {
        self.recv_frame_until(writer_mutex, None)
    }

    /// Reads the next JSON frame from the input stream, enforcing an optional overall
    /// `deadline` and bounding consecutive WebSocket control frames (`Ping` / `Pong`)
    /// and continuation frames so control traffic cannot bypass RPC timeouts or frame budgets.
    ///
    /// If `deadline` or a socket read timeout expires cleanly *between* WebSocket fragments
    /// (before consuming byte 0 of the next frame header), the partial fragment buffer is
    /// retained on `self`. If a timeout, EOF, or framing violation occurs *mid-frame*,
    /// `framing_corrupted` is latched permanently so leftover payload bytes can never be
    /// misparsed as a subsequent frame header.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] on EOF, deadline expiry (`TimedOut`), excessive control
    /// frames (`InvalidData`), or framing error.
    #[allow(clippy::too_many_lines)]
    pub fn recv_frame_until(
        &mut self,
        writer_mutex: &std::sync::Mutex<WireWriter>,
        deadline: Option<Instant>,
    ) -> io::Result<String> {
        if let Self::WebSocket {
            framing_corrupted: true,
            ..
        } = self
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket stream framing desynchronized; reconnect required",
            ));
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "transport read deadline exceeded before frame read",
            ));
        }
        match self {
            Self::Ndjson { reader } => {
                let line = read_bounded_line(reader, MAX_FRAME_BYTES)?;
                Ok(line.trim_end_matches(['\r', '\n']).to_string())
            }
            Self::WebSocket {
                reader,
                fragmented,
                continuation_frames,
                framing_corrupted,
            } => {
                let _deadline_guard = WsReadDeadlineGuard::set(deadline);
                let mut control_frames = 0usize;
                loop {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "transport read deadline exceeded during WebSocket receive loop",
                        ));
                    }
                    let frame = match read_raw_ws_frame_tracked(reader, deadline) {
                        Ok(f) => f,
                        Err((e, any_consumed)) => {
                            let clean_boundary_timeout = !any_consumed
                                && matches!(
                                    e.kind(),
                                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                                );
                            if !clean_boundary_timeout {
                                *framing_corrupted = true;
                                *fragmented = None;
                                *continuation_frames = 0;
                            }
                            return Err(e);
                        }
                    };
                    if frame.masked {
                        *framing_corrupted = true;
                        *fragmented = None;
                        *continuation_frames = 0;
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "RFC 6455 server-to-client frames must not be masked",
                        ));
                    }
                    match frame.opcode {
                        0x8 => {
                            *fragmented = None;
                            *continuation_frames = 0;
                            if let Ok(mut w) = writer_mutex.lock() {
                                let _ = w.send_ws_control_frame(0x8, &[]);
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "received WebSocket close frame",
                            ));
                        }
                        0x9 => {
                            control_frames += 1;
                            if control_frames > MAX_WS_CONTROL_FRAMES_PER_MESSAGE {
                                *framing_corrupted = true;
                                *fragmented = None;
                                *continuation_frames = 0;
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "excessive WebSocket Ping frames before text message",
                                ));
                            }
                            let mut w = writer_mutex
                                .lock()
                                .map_err(|_| io::Error::other("WebSocket writer mutex poisoned"))?;
                            w.send_ws_control_frame(0xA, &frame.payload)?;
                        }
                        0xA => {
                            control_frames += 1;
                            if control_frames > MAX_WS_CONTROL_FRAMES_PER_MESSAGE {
                                *framing_corrupted = true;
                                *fragmented = None;
                                *continuation_frames = 0;
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "excessive WebSocket Pong frames before text message",
                                ));
                            }
                        }
                        0x1 => {
                            if fragmented.is_some() {
                                *framing_corrupted = true;
                                *fragmented = None;
                                *continuation_frames = 0;
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "received new text opcode before fragmented message completed",
                                ));
                            }
                            if frame.fin {
                                return String::from_utf8(frame.payload).map_err(|e| {
                                    *framing_corrupted = true;
                                    io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("invalid UTF-8: {e}"),
                                    )
                                });
                            }
                            *fragmented = Some(frame.payload);
                            *continuation_frames = 0;
                        }
                        0x0 => {
                            *continuation_frames += 1;
                            if *continuation_frames > MAX_WS_CONTINUATION_FRAMES_PER_MESSAGE {
                                *framing_corrupted = true;
                                *fragmented = None;
                                *continuation_frames = 0;
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "excessive WebSocket continuation frames",
                                ));
                            }
                            let Some(buf) = fragmented.as_mut() else {
                                *framing_corrupted = true;
                                *continuation_frames = 0;
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "received continuation frame without initial text frame",
                                ));
                            };
                            if buf.len().saturating_add(frame.payload.len()) > MAX_FRAME_BYTES {
                                *framing_corrupted = true;
                                *fragmented = None;
                                *continuation_frames = 0;
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "reassembled WebSocket message exceeds MAX_FRAME_BYTES",
                                ));
                            }
                            buf.extend_from_slice(&frame.payload);
                            if frame.fin {
                                let complete = fragmented.take().unwrap_or_default();
                                *continuation_frames = 0;
                                return String::from_utf8(complete).map_err(|e| {
                                    *framing_corrupted = true;
                                    io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("invalid UTF-8: {e}"),
                                    )
                                });
                            }
                        }
                        other => {
                            *framing_corrupted = true;
                            *fragmented = None;
                            *continuation_frames = 0;
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unsupported WebSocket opcode 0x{other:x}"),
                            ));
                        }
                    }
                }
            }
        }
    }
}
