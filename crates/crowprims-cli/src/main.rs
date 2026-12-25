use clap::{Args, Parser, Subcommand, ValueEnum};
use crowprims_sessions::{
    Cancellation, DiscoveryReport, DiscoveryRequest, DriverRegistry, Harness, IdentityMarker,
    IdentitySearchRequest, RecoveryCensusRequest, SearchLimits,
};
use crowprims_transcripts::scrub::{scrub_display_text, scrub_multiline_terminal_text};
use crowprims_transcripts::{
    read_transcript_page, search_text, CwdFilter, CwdFilterMode, MatchMode, PageMode,
    SessionLivenessFilter, TextSearchLimits, TextSearchMode, TextSearchReport, TextSearchRequest,
    TranscriptError, TranscriptItem, TranscriptLimits, TranscriptPage, TranscriptPageRequest,
    TranscriptRoot, TranscriptStatus, DEFAULT_MAX_ITEMS, DEFAULT_MAX_ITEM_TEXT_BYTES,
    DEFAULT_MAX_PAGE_BYTES, DEFAULT_MAX_SOURCE_SCAN_BYTES, DEFAULT_SEARCH_MAX_BYTES_PER_SESSION,
    DEFAULT_SEARCH_MAX_CANDIDATES, DEFAULT_SEARCH_MAX_ELAPSED_MS, DEFAULT_SEARCH_MAX_RESULTS,
    DEFAULT_SEARCH_MAX_SESSIONS_INSPECTED, DEFAULT_SEARCH_MAX_TOTAL_SCAN_BYTES,
    MAX_SNIPPET_SCALARS, MAX_TITLE_SCALARS,
};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

#[derive(Parser)]
#[command(
    name = "crowprims",
    version,
    about = "Observe local coding-harness sessions",
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List content-free session metadata from installed harnesses.
    List(ListArgs),
    /// Get one session by harness and exact session identifier.
    ///
    /// `--max-sessions` bounds enumeration work for the lookup (output
    /// holds at most the one pair); a target beyond the bound is an
    /// honest miss with `sessions_truncated`.
    Get(GetArgs),
    /// Search bounded session sources for labeled exact identity markers.
    Search(SearchArgs),
    /// Examine bounded session metadata using a structured recovery request.
    RecoveryCensus(RecoveryCensusArgs),
    /// Read one bounded, normalized conversation transcript page for a session.
    Transcript(TranscriptArgs),
    /// Search or browse on-machine session text with fair per-harness budgets.
    SearchText(SearchTextArgs),
}

#[derive(Args)]
struct RecoveryCensusArgs {
    /// Path to a recovery-census request JSON file.
    #[arg(long)]
    request: PathBuf,
    /// Emit the complete report as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ListArgs {
    #[command(flatten)]
    discovery: DiscoveryArgs,

    /// Emit the complete discovery report as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct GetArgs {
    /// Harness that owns the session identifier.
    #[arg(value_enum)]
    target_harness: HarnessArg,

    /// Exact harness session identifier.
    session_id: String,

    #[command(flatten)]
    discovery: DiscoveryArgs,

    /// Emit the complete lookup report as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct SearchArgs {
    #[command(flatten)]
    discovery: DiscoveryArgs,

    /// Labeled exact marker as LABEL=VALUE. Only LABEL is emitted.
    #[arg(long = "marker", value_parser = parse_marker)]
    markers: Vec<IdentityMarker>,

    /// Maximum bytes inspected per session source.
    #[arg(long, default_value_t = 1_048_576)]
    max_source_bytes: usize,

    /// Maximum matching sessions returned.
    #[arg(long, default_value_t = 100)]
    max_results: usize,

    /// Emit the complete identity-search report as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct DiscoveryArgs {
    /// Synthetic or actual home directory containing harness state.
    #[arg(long)]
    home: Option<PathBuf>,

    /// Include only sessions rooted at or below this working directory.
    #[arg(long)]
    cwd: Option<PathBuf>,

    /// Include sessions updated within this many hours. Zero disables the bound.
    #[arg(long, default_value_t = 168)]
    since_hours: u64,

    /// Restrict discovery to one or more harnesses.
    #[arg(long, value_enum)]
    harness: Vec<HarnessArg>,

    /// Maximum sessions enumerated (work bound for list/search/get).
    #[arg(long, default_value_t = 1000)]
    max_sessions: usize,
}

#[derive(Clone, Copy, ValueEnum)]
enum LivenessArg {
    All,
    Live,
    Inactive,
}

impl From<LivenessArg> for SessionLivenessFilter {
    fn from(value: LivenessArg) -> Self {
        match value {
            LivenessArg::All => Self::All,
            LivenessArg::Live => Self::ObservedLiveOnly,
            LivenessArg::Inactive => Self::InactiveOnly,
        }
    }
}

#[derive(Args)]
struct TranscriptArgs {
    /// Harness that owns the session identifier.
    #[arg(value_enum)]
    target_harness: HarnessArg,

    /// Exact harness session identifier.
    session_id: String,

    /// Synthetic or actual home directory containing harness state.
    #[arg(long, conflicts_with = "source_root")]
    home: Option<PathBuf>,

    /// Direct harness store root (mutually exclusive with --home).
    #[arg(long)]
    source_root: Option<PathBuf>,

    /// Continue forward pagination strictly after this opaque cursor.
    #[arg(long)]
    cursor: Option<String>,

    /// Poll incremental tail continuation strictly after this opaque cursor.
    #[arg(long)]
    after: Option<String>,

    /// Center the page window around this sequence identifier (0..=2^53-1).
    #[arg(long)]
    around: Option<u64>,

    /// Return the most recent `LAST_N` conversation items (1..=500).
    #[arg(long)]
    tail: Option<usize>,

    /// Maximum conversation items returned in this page (1..=500).
    #[arg(long, default_value_t = DEFAULT_MAX_ITEMS)]
    max_items: usize,

    /// Maximum UTF-8 bytes retained per item text or preview field (1..=262144).
    #[arg(long, default_value_t = DEFAULT_MAX_ITEM_TEXT_BYTES)]
    max_item_text_bytes: usize,

    /// Maximum approximate serialized page size in bytes (512..=4194304).
    #[arg(long, default_value_t = DEFAULT_MAX_PAGE_BYTES)]
    max_page_bytes: usize,

    /// Maximum source bytes scanned for this page request (1024..=134217728).
    #[arg(long, default_value_t = DEFAULT_MAX_SOURCE_SCAN_BYTES)]
    max_source_scan_bytes: usize,

    /// Emit the complete transcript page as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
#[allow(clippy::struct_excessive_bools)]
struct SearchTextArgs {
    /// Optional query text (omit both --query and --query-stdin, or pass empty/whitespace to --query, for browse mode).
    #[arg(long, conflicts_with = "query_stdin")]
    query: Option<String>,

    /// Read non-empty query text from standard input (avoids exposing sensitive search terms in process arguments).
    #[arg(long)]
    query_stdin: bool,

    /// Match the trimmed query as a single contiguous phrase instead of all whitespace terms.
    #[arg(long)]
    phrase: bool,

    /// Synthetic or actual home directory containing harness state.
    #[arg(long, conflicts_with = "source_roots")]
    home: Option<PathBuf>,

    /// Direct harness store root as HARNESS=PATH (repeatable; mutually exclusive with --home, requires --liveness all).
    #[arg(
        long = "source-root",
        value_name = "HARNESS=PATH",
        value_parser = parse_source_root
    )]
    source_roots: Vec<(Harness, PathBuf)>,

    /// Include only sessions matching this working directory.
    #[arg(long)]
    cwd: Option<PathBuf>,

    /// Require exact working-directory equality instead of subtree containment (requires --cwd).
    #[arg(long)]
    cwd_exact: bool,

    /// Include sessions updated within this many hours. Zero disables the bound.
    #[arg(long, default_value_t = 168)]
    since_hours: u64,

    /// Exclude sessions updated at or after this RFC 3339 timestamp.
    #[arg(long)]
    before: Option<String>,

    /// Restrict discovery and search to one or more harnesses.
    #[arg(long, value_enum)]
    harness: Vec<HarnessArg>,

    /// Filter candidates by observed process liveness.
    #[arg(long, value_enum, default_value_t = LivenessArg::All)]
    liveness: LivenessArg,

    /// Include single-line scrubbed match snippets (default: off).
    #[arg(long)]
    snippets: bool,

    /// Search `tool_call` `arguments_preview` and `tool_result` `output_preview` (default: off).
    #[arg(long)]
    include_tool_payloads: bool,

    /// Maximum candidate sessions enumerated across selected harnesses (1..=10000).
    #[arg(long, default_value_t = DEFAULT_SEARCH_MAX_CANDIDATES)]
    max_candidates: usize,

    /// Maximum matching or browse rows returned (1..=1000).
    #[arg(long, default_value_t = DEFAULT_SEARCH_MAX_RESULTS)]
    max_results: usize,

    /// Maximum candidate sessions opened for transcript inspection (1..=10000).
    #[arg(long, default_value_t = DEFAULT_SEARCH_MAX_SESSIONS_INSPECTED)]
    max_sessions_inspected: usize,

    /// Maximum source bytes scanned per inspected session (1024..=134217728).
    #[arg(long, default_value_t = DEFAULT_SEARCH_MAX_BYTES_PER_SESSION)]
    max_bytes_per_session: usize,

    /// Maximum cumulative source bytes scanned across all sessions (1024..=1073741824).
    #[arg(long, default_value_t = DEFAULT_SEARCH_MAX_TOTAL_SCAN_BYTES)]
    max_total_scan_bytes: usize,

    /// Maximum wall-clock search time in milliseconds (1..=600000).
    #[arg(long, default_value_t = DEFAULT_SEARCH_MAX_ELAPSED_MS)]
    max_elapsed_ms: u64,

    /// Emit the complete text-search report as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum HarnessArg {
    Agy,
    ClaudeCode,
    Codex,
    Grok,
    #[value(name = "opencode")]
    OpenCode,
}

impl From<HarnessArg> for Harness {
    fn from(value: HarnessArg) -> Self {
        match value {
            HarnessArg::Agy => Self::Agy,
            HarnessArg::ClaudeCode => Self::ClaudeCode,
            HarnessArg::Codex => Self::Codex,
            HarnessArg::Grok => Self::Grok,
            HarnessArg::OpenCode => Self::OpenCode,
        }
    }
}

fn main() {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            // Parse diagnostics never echo caller input: marker values,
            // home/cwd paths, and other argv are sensitive, and clap's
            // default errors quote the offending value. Help and version
            // are static text and stay available through clap itself.
            use clap::error::ErrorKind;
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp
                    | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
                    | ErrorKind::DisplayVersion
            ) {
                error.exit();
            }
            eprintln!("crowprims: invalid argument");
            std::process::exit(2);
        }
    };
    if let Err(error) = run(cli) {
        eprintln!("crowprims: {error}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Command::List(args) => list(args),
        Command::Get(args) => get(args),
        Command::Search(args) => search(args),
        Command::RecoveryCensus(args) => recovery_census(&args),
        Command::Transcript(args) => transcript(args),
        Command::SearchText(args) => search_text_cmd(args),
    }
}

fn recovery_census(args: &RecoveryCensusArgs) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = std::fs::read(&args.request).map_err(|_| "recovery request file unreadable")?;
    let request = RecoveryCensusRequest::from_json(&bytes)?;
    let report = DriverRegistry::with_default_drivers()
        .recovery_census(&request, &Cancellation::default())?;
    if args.json {
        serde_json::to_writer(io::stdout().lock(), &report)?;
        println!();
    } else {
        let mut out = io::BufWriter::new(io::stdout().lock());
        for session in &report.sessions {
            writeln!(
                out,
                "{}\t{}\t{}\t{}",
                session.record.harness.as_str(),
                session.record.session_id,
                session.selection_time.as_deref().unwrap_or("unknown"),
                session.record.source.locator.display()
            )?;
        }
        writeln!(
            out,
            "coverage={} matched={} truncated={}",
            if report.examination_complete {
                "complete"
            } else {
                "partial"
            },
            report
                .matched_total
                .map_or_else(|| "unknown".to_owned(), |value| value.to_string()),
            report.results_truncated
        )?;
    }
    Ok(())
}

fn list(args: ListArgs) -> Result<(), Box<dyn std::error::Error>> {
    let request = discovery_request(args.discovery)?;
    let report = DriverRegistry::with_default_drivers().discover(&request)?;
    write_discovery_report(&report, args.json, &request.home)
}

fn get(args: GetArgs) -> Result<(), Box<dyn std::error::Error>> {
    let request = discovery_request(args.discovery)?;
    let report = DriverRegistry::with_default_drivers().get(
        &request,
        args.target_harness.into(),
        &args.session_id,
    )?;
    write_discovery_report(&report, args.json, &request.home)
}

fn search(args: SearchArgs) -> Result<(), Box<dyn std::error::Error>> {
    let max_sessions = args.discovery.max_sessions;
    let request = IdentitySearchRequest {
        discovery: discovery_request(args.discovery)?,
        markers: args.markers,
        limits: SearchLimits {
            max_source_bytes: args.max_source_bytes,
            max_sessions,
            max_results: args.max_results,
        },
    };
    let report = DriverRegistry::with_default_drivers().search_exact(&request)?;
    if args.json {
        serde_json::to_writer_pretty(io::stdout().lock(), &report)?;
        println!();
    } else {
        let mut stdout = io::BufWriter::new(io::stdout().lock());
        for found in &report.matches {
            writeln!(
                stdout,
                "{}\t{}\t{}",
                found.session.harness.as_str(),
                found.session.session_id,
                found.marker_labels.join(",")
            )?;
        }
    }
    for warning in &report.warnings {
        eprintln!(
            "crowprims: {}: {}",
            warning.driver,
            redact_home(&warning.message, &request.discovery.home)
        );
    }
    Ok(())
}

fn discovery_request(args: DiscoveryArgs) -> Result<DiscoveryRequest, Box<dyn std::error::Error>> {
    let home = match args.home {
        Some(home) => home,
        None => PathBuf::from(env::var_os("HOME").ok_or("HOME is not set; use --home")?),
    };
    let mut request = DiscoveryRequest::new(home);
    request.working_directory = args.cwd;
    request.harnesses = args
        .harness
        .into_iter()
        .map(Into::into)
        .collect::<BTreeSet<_>>();
    if !(1..=10_000).contains(&args.max_sessions) {
        return Err("--max-sessions must be between 1 and 10000".into());
    }
    request.max_sessions = args.max_sessions;
    request.modified_since = modified_since(args.since_hours)?;

    Ok(request)
}

/// Closed time-bound construction for `--since-hours`.
///
/// Zero disables the bound (documented). Any other value must survive three
/// checked steps — hours-to-seconds multiplication, `Duration` construction,
/// and calendar subtraction — or the CLI fails with a static error. There
/// is deliberately no saturating or wrapping path: an unrepresentable bound
/// is never silently clamped, and `Duration::hours` with an unchecked
/// integer is unreachable from argv.
fn modified_since(hours: u64) -> Result<Option<OffsetDateTime>, &'static str> {
    if hours == 0 {
        return Ok(None);
    }
    let seconds = hours
        .checked_mul(3_600)
        .and_then(|seconds| i64::try_from(seconds).ok())
        .ok_or("--since-hours is too large")?;
    let duration = Duration::seconds(seconds);
    OffsetDateTime::now_utc()
        .checked_sub(duration)
        .ok_or("--since-hours is too large")
        .map(Some)
}

fn write_discovery_report(
    report: &DiscoveryReport,
    json: bool,
    home: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    if json {
        serde_json::to_writer_pretty(io::stdout().lock(), &report)?;
        println!();
    } else {
        let mut stdout = io::BufWriter::new(io::stdout().lock());
        for session in &report.sessions {
            writeln!(
                stdout,
                "{}\t{}\t{}\t{}\t{}",
                session.harness.as_str(),
                session.session_id,
                session.updated_at.as_deref().unwrap_or("unknown"),
                session
                    .working_directory
                    .as_deref()
                    .map_or_else(|| "unknown".into(), |path| path.to_string_lossy()),
                if session.observed_live {
                    "observed-live"
                } else {
                    "not-observed"
                }
            )?;
        }
    }
    for warning in &report.warnings {
        eprintln!(
            "crowprims: {}: {}",
            warning.driver,
            redact_home(&warning.message, home)
        );
    }
    Ok(())
}

/// Redact the effective home prefix from stderr diagnostics.
///
/// Report locators keep full paths on stdout: that is locally sensitive
/// output the operator chose to emit. Stderr is the shared-log surface, so
/// the home prefix becomes `<home>` there. A longer path that merely shares
/// the prefix is over-redacted rather than leaked, which is the safe
/// direction here.
fn redact_home(message: &str, home: &Path) -> String {
    let home = home.to_string_lossy();
    let trimmed = home.trim_end_matches('/');
    if trimmed.is_empty() {
        return message.to_owned();
    }
    message.replace(trimmed, "<home>")
}

fn parse_marker(value: &str) -> Result<IdentityMarker, String> {
    let (label, exact) = value
        .split_once('=')
        .ok_or_else(|| "marker must use LABEL=VALUE".to_owned())?;
    if label.is_empty() || exact.is_empty() {
        return Err("marker label and value must be non-empty".to_owned());
    }
    Ok(IdentityMarker {
        label: label.to_owned(),
        exact: exact.to_owned(),
    })
}

fn parse_source_root(value: &str) -> Result<(Harness, PathBuf), String> {
    let (raw_harness, raw_path) = value
        .split_once('=')
        .ok_or_else(|| "source root must use HARNESS=PATH".to_owned())?;
    if raw_harness.is_empty() || raw_path.is_empty() {
        return Err("source root harness and path must be non-empty".to_owned());
    }
    let harness_arg =
        HarnessArg::from_str(raw_harness, false).map_err(|_| "unknown harness".to_owned())?;
    Ok((harness_arg.into(), PathBuf::from(raw_path)))
}

/// Redact multiple directory prefixes (`<source-root>`, `<home>`, etc.) in
/// longest-prefix-first order. Bare root prefixes (`"/"` / `"\\"`) become
/// empty after trimming trailing separators and are intentionally skipped
/// (matching `redact_home`) so path separators inside placeholders and prose
/// such as `"read/write"` are never corrupted.
fn redact_paths(message: &str, bases: &[(PathBuf, &'static str)]) -> String {
    let mut ordered: Vec<(String, &'static str)> = bases
        .iter()
        .filter_map(|(path, placeholder)| {
            let s = path.to_string_lossy();
            let trimmed = s.trim_end_matches(['/', '\\']);
            (!trimmed.is_empty()).then(|| (trimmed.to_owned(), *placeholder))
        })
        .collect();
    ordered.sort_by_key(|b| std::cmp::Reverse(b.0.len()));
    let mut out = message.to_owned();
    for (prefix, placeholder) in ordered {
        out = out.replace(&prefix, placeholder);
    }
    out
}

fn transcript(args: TranscriptArgs) -> Result<(), Box<dyn std::error::Error>> {
    let mode_count = u8::from(args.cursor.is_some())
        + u8::from(args.after.is_some())
        + u8::from(args.around.is_some())
        + u8::from(args.tail.is_some());
    if mode_count > 1 {
        return Err(
            "transcript pagination mode flags (--cursor, --after, --around, --tail) are mutually exclusive"
                .into(),
        );
    }

    let (root, redact_base) = if let Some(src) = args.source_root {
        (TranscriptRoot::SourceRoot(src.clone()), src)
    } else {
        let home = match args.home {
            Some(home) => home,
            None => PathBuf::from(env::var_os("HOME").ok_or("HOME is not set; use --home")?),
        };
        (TranscriptRoot::Home(home.clone()), home)
    };

    let mode = if let Some(cursor) = args.cursor {
        PageMode::Forward {
            after_cursor: Some(cursor),
        }
    } else if let Some(cursor) = args.after {
        PageMode::After { cursor }
    } else if let Some(target_seq) = args.around {
        PageMode::Around { target_seq }
    } else if let Some(last_n) = args.tail {
        PageMode::Tail { last_n }
    } else {
        PageMode::Forward { after_cursor: None }
    };

    let session_id_for_redact = args.session_id.clone();
    let req = TranscriptPageRequest {
        root,
        harness: args.target_harness.into(),
        session_id: args.session_id,
        mode,
        limits: TranscriptLimits {
            max_items: args.max_items,
            max_item_text_bytes: args.max_item_text_bytes,
            max_page_bytes: args.max_page_bytes,
            max_source_scan_bytes: args.max_source_scan_bytes,
        },
    };

    let page = read_transcript_page(&req).map_err(|err| {
        format_cli_transcript_error(&err, &redact_base, Some(&session_id_for_redact))
    })?;

    if args.json {
        serde_json::to_writer_pretty(io::stdout().lock(), &page)?;
        println!();
    } else {
        write_human_transcript_page(&page)?;
    }

    for warning in &page.warnings {
        let msg = redact_token(
            &redact_home(&warning.message, &redact_base),
            Some(&session_id_for_redact),
            "<session>",
        );
        eprintln!(
            "crowprims: {}: {}",
            scrub_display_text(warning.driver, 128),
            scrub_display_text(&msg, 512)
        );
    }
    Ok(())
}

fn transcript_status_str(status: TranscriptStatus) -> &'static str {
    match status {
        TranscriptStatus::Available => "available",
        TranscriptStatus::TranscriptUnavailable => "transcript_unavailable",
        TranscriptStatus::StaleCursor => "stale_cursor",
    }
}

#[allow(clippy::too_many_lines)]
fn write_human_transcript_page(page: &TranscriptPage) -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    let clean_sid = scrub_display_text(&page.session.session_id, 256);
    let clean_cwd = page.session.working_directory.as_deref().map_or_else(
        || "-".to_owned(),
        |p| scrub_display_text(&p.to_string_lossy(), 4096),
    );
    let clean_title = page.title.as_deref().map_or_else(
        || "-".to_owned(),
        |t| scrub_display_text(t, MAX_TITLE_SCALARS),
    );

    writeln!(
        out,
        "session\t{}\t{}\tstatus={}\tcwd={}\ttitle={}\titems={}\ttruncated={}\thas_more={}",
        page.session.harness.as_str(),
        clean_sid,
        transcript_status_str(page.transcript_status),
        clean_cwd,
        clean_title,
        page.items.len(),
        page.page_truncated,
        page.has_more
    )?;

    for item in &page.items {
        match item {
            TranscriptItem::User {
                seq,
                timestamp,
                text,
                content_truncated,
            } => {
                let ts = timestamp
                    .as_deref()
                    .map_or_else(|| "-".to_owned(), |t| scrub_display_text(t, 64));
                writeln!(out, "[{seq}] user ts={ts} truncated={content_truncated}")?;
                let body = scrub_multiline_terminal_text(text);
                if !body.is_empty() {
                    writeln!(out, "{body}")?;
                }
            }
            TranscriptItem::Assistant {
                seq,
                timestamp,
                text,
                model,
                content_truncated,
            } => {
                let ts = timestamp
                    .as_deref()
                    .map_or_else(|| "-".to_owned(), |t| scrub_display_text(t, 64));
                let mdl = model
                    .as_deref()
                    .map_or_else(|| "-".to_owned(), |m| scrub_display_text(m, 256));
                writeln!(
                    out,
                    "[{seq}] assistant ts={ts} model={mdl} truncated={content_truncated}"
                )?;
                let body = scrub_multiline_terminal_text(text);
                if !body.is_empty() {
                    writeln!(out, "{body}")?;
                }
            }
            TranscriptItem::Reasoning {
                seq,
                timestamp,
                summary_text,
                redacted,
                content_truncated,
            } => {
                let ts = timestamp
                    .as_deref()
                    .map_or_else(|| "-".to_owned(), |t| scrub_display_text(t, 64));
                writeln!(
                    out,
                    "[{seq}] reasoning ts={ts} redacted={redacted} truncated={content_truncated}"
                )?;
                if let Some(summary) = summary_text {
                    let body = scrub_multiline_terminal_text(summary);
                    if !body.is_empty() {
                        writeln!(out, "{body}")?;
                    }
                }
            }
            TranscriptItem::ToolCall {
                seq,
                timestamp,
                tool_name,
                call_id,
                arguments_preview,
                content_truncated,
            } => {
                let ts = timestamp
                    .as_deref()
                    .map_or_else(|| "-".to_owned(), |t| scrub_display_text(t, 64));
                let tool = scrub_display_text(tool_name, 256);
                let cid = call_id
                    .as_deref()
                    .map_or_else(|| "-".to_owned(), |c| scrub_display_text(c, 256));
                writeln!(
                    out,
                    "[{seq}] tool_call ts={ts} tool={tool} call_id={cid} truncated={content_truncated}"
                )?;
                if let Some(args) = arguments_preview {
                    let body = scrub_multiline_terminal_text(args);
                    if !body.is_empty() {
                        writeln!(out, "{body}")?;
                    }
                }
            }
            TranscriptItem::ToolResult {
                seq,
                timestamp,
                tool_name,
                call_id,
                is_error,
                output_preview,
                content_truncated,
            } => {
                let ts = timestamp
                    .as_deref()
                    .map_or_else(|| "-".to_owned(), |t| scrub_display_text(t, 64));
                let tool = tool_name
                    .as_deref()
                    .map_or_else(|| "-".to_owned(), |t| scrub_display_text(t, 256));
                let cid = call_id
                    .as_deref()
                    .map_or_else(|| "-".to_owned(), |c| scrub_display_text(c, 256));
                let err_flag = is_error.map_or_else(|| "-".to_owned(), |b| b.to_string());
                writeln!(
                    out,
                    "[{seq}] tool_result ts={ts} tool={tool} call_id={cid} is_error={err_flag} truncated={content_truncated}"
                )?;
                if let Some(output) = output_preview {
                    let body = scrub_multiline_terminal_text(output);
                    if !body.is_empty() {
                        writeln!(out, "{body}")?;
                    }
                }
            }
            TranscriptItem::SystemEvent {
                seq,
                timestamp,
                event_kind,
                detail,
                content_truncated,
            } => {
                let ts = timestamp
                    .as_deref()
                    .map_or_else(|| "-".to_owned(), |t| scrub_display_text(t, 64));
                let kind = scrub_display_text(event_kind, 128);
                writeln!(
                    out,
                    "[{seq}] system_event ts={ts} kind={kind} truncated={content_truncated}"
                )?;
                if let Some(det) = detail {
                    let body = scrub_multiline_terminal_text(det);
                    if !body.is_empty() {
                        writeln!(out, "{body}")?;
                    }
                }
            }
        }
    }
    if let Some(cursor) = page.next_cursor.as_deref() {
        writeln!(out, "next_cursor\t{}", scrub_display_text(cursor, 2048))?;
    }
    out.flush()
}

fn search_text_cmd(args: SearchTextArgs) -> Result<(), Box<dyn std::error::Error>> {
    if args.cwd_exact && args.cwd.is_none() {
        return Err("--cwd-exact requires --cwd".into());
    }
    let since = modified_since(args.since_hours)?;
    let before = match args.before.as_deref() {
        Some(raw) => Some(
            OffsetDateTime::parse(raw.trim(), &Rfc3339)
                .map_err(|_| "--before must be a valid RFC 3339 timestamp")?,
        ),
        None => None,
    };

    let query = if args.query_stdin {
        Some(read_query_from_stdin()?)
    } else {
        args.query
    };

    let mut redact_bases: Vec<(PathBuf, &'static str)> = Vec::new();
    let mut req = if args.source_roots.is_empty() {
        let home = match args.home {
            Some(home) => home,
            None => PathBuf::from(
                env::var_os("HOME").ok_or("HOME is not set; use --home or --source-root")?,
            ),
        };
        redact_bases.push((home.clone(), "<home>"));
        let mut r = TextSearchRequest::from_home(home);
        r.harnesses = args
            .harness
            .into_iter()
            .map(Into::into)
            .collect::<BTreeSet<_>>();
        r
    } else {
        let mut roots_map = BTreeMap::new();
        for (harness, path) in args.source_roots {
            redact_bases.push((path.clone(), "<source-root>"));
            if roots_map.insert(harness, path).is_some() {
                return Err("duplicate --source-root harness".into());
            }
        }
        if let Some(env_home) = env::var_os("HOME") {
            redact_bases.push((PathBuf::from(env_home), "<home>"));
        }
        if !args.harness.is_empty() {
            let selected: BTreeSet<Harness> = args.harness.into_iter().map(Into::into).collect();
            if !selected.iter().all(|h| roots_map.contains_key(h)) {
                return Err("each requested --harness must have a matching --source-root".into());
            }
            roots_map.retain(|h, _| selected.contains(h));
        }
        TextSearchRequest::from_source_roots(roots_map)
    };
    req.query = query;
    req.match_mode = if args.phrase {
        MatchMode::Phrase
    } else {
        MatchMode::AllTerms
    };
    req.working_directory = args.cwd.map(|path| CwdFilter {
        path,
        mode: if args.cwd_exact {
            CwdFilterMode::Exact
        } else {
            CwdFilterMode::Subtree
        },
    });
    req.modified_since = since;
    req.before_exclusive = before;
    req.liveness = args.liveness.into();
    req.include_snippets = args.snippets;
    req.include_tool_payloads = args.include_tool_payloads;
    req.limits = TextSearchLimits {
        max_candidates: args.max_candidates,
        max_results: args.max_results,
        max_sessions_inspected: args.max_sessions_inspected,
        max_bytes_per_session: args.max_bytes_per_session,
        max_total_scan_bytes: args.max_total_scan_bytes,
        max_elapsed_ms: args.max_elapsed_ms,
    };

    let report = search_text(&req, &Cancellation::default())
        .map_err(|err| format_cli_transcript_error_multi(&err, &redact_bases, None))?;

    if args.json {
        serde_json::to_writer_pretty(io::stdout().lock(), &report)?;
        println!();
    } else {
        write_human_text_search_report(&report, since, before)?;
    }

    for warning in &report.warnings {
        eprintln!(
            "crowprims: {}: {}",
            scrub_display_text(warning.driver, 128),
            scrub_display_text(&redact_paths(&warning.message, &redact_bases), 512)
        );
    }
    Ok(())
}

fn redact_token(message: &str, token: Option<&str>, placeholder: &str) -> String {
    let Some(tok) = token.filter(|t| !t.is_empty()) else {
        return message.to_owned();
    };
    message.replace(tok, placeholder)
}

fn format_cli_transcript_error(
    err: &TranscriptError,
    redact_base: &Path,
    redact_session_id: Option<&str>,
) -> String {
    let bases = [(redact_base.to_path_buf(), "<home>")];
    format_cli_transcript_error_multi(err, &bases, redact_session_id)
}

fn format_cli_transcript_error_multi(
    err: &TranscriptError,
    redact_bases: &[(PathBuf, &'static str)],
    redact_session_id: Option<&str>,
) -> String {
    let raw = match err {
        TranscriptError::InvalidRequest(msg) => format!("invalid transcript request: {msg}"),
        TranscriptError::InvalidCursor(msg) => format!("invalid transcript cursor: {msg}"),
        TranscriptError::SessionNotFound { harness, .. } => {
            format!("session not found for harness {}", harness.as_str())
        }
        TranscriptError::UnsafeSource { path } => {
            format!("refusing unsafe transcript source at {}", path.display())
        }
        TranscriptError::SourceChangedDuringRead { path } => {
            format!(
                "transcript source changed during read at {}",
                path.display()
            )
        }
        TranscriptError::Io { path, source } => {
            format!(
                "I/O error reading transcript source at {}: {source}",
                path.display()
            )
        }
        TranscriptError::Sqlite { path, source } => {
            format!(
                "SQLite error reading transcript source at {}: {source}",
                path.display()
            )
        }
    };
    let paths_redacted = redact_paths(&raw, redact_bases);
    let fully_redacted = redact_token(&paths_redacted, redact_session_id, "<session>");
    scrub_display_text(&fully_redacted, 512)
}

fn text_search_mode_str(mode: TextSearchMode) -> &'static str {
    match mode {
        TextSearchMode::Browse => "browse",
        TextSearchMode::AllTerms => "all_terms",
        TextSearchMode::Phrase => "phrase",
    }
}

const MAX_STDIN_QUERY_BYTES: usize = 4096;

fn read_query_from_stdin() -> Result<String, &'static str> {
    use std::io::Read as _;
    let mut buf = Vec::new();
    io::stdin()
        .lock()
        .take((MAX_STDIN_QUERY_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| "failed to read query from standard input")?;
    if buf.len() > MAX_STDIN_QUERY_BYTES {
        return Err("--query-stdin input exceeds maximum query length");
    }
    let text = String::from_utf8(buf).map_err(|_| "--query-stdin input must be valid UTF-8")?;
    let stripped = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text);
    if stripped.trim().is_empty() {
        return Err(
            "--query-stdin received an empty query; omit both --query and --query-stdin for browse mode",
        );
    }
    Ok(stripped.to_owned())
}

fn write_human_text_search_report(
    report: &TextSearchReport,
    since: Option<OffsetDateTime>,
    before: Option<OffsetDateTime>,
) -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for hit in &report.hits {
        let sid = scrub_display_text(&hit.session.session_id, 256);
        let updated = hit
            .session
            .updated_at
            .as_deref()
            .map_or_else(|| "unknown".to_owned(), |u| scrub_display_text(u, 64));
        let cwd = hit.session.working_directory.as_deref().map_or_else(
            || "unknown".to_owned(),
            |p| scrub_display_text(&p.to_string_lossy(), 4096),
        );
        let liveness = if hit.session.observed_live {
            "observed-live"
        } else {
            "not-observed"
        };
        let first_seq = hit
            .first_match_seq
            .map_or_else(|| "-".to_owned(), |s| s.to_string());
        let title = hit.title.as_deref().map_or_else(
            || "-".to_owned(),
            |t| scrub_display_text(t, MAX_TITLE_SCALARS),
        );
        let snippet = hit.snippet.as_deref().map_or_else(
            || "-".to_owned(),
            |s| scrub_display_text(s, MAX_SNIPPET_SCALARS),
        );
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            hit.session.harness.as_str(),
            sid,
            updated,
            cwd,
            liveness,
            transcript_status_str(hit.transcript_status),
            hit.matched_turn_count,
            first_seq,
            title,
            snippet
        )?;
    }
    let since_str = since
        .and_then(|dt| dt.format(&Rfc3339).ok())
        .unwrap_or_else(|| "unbounded".to_owned());
    let before_str = before
        .and_then(|dt| dt.format(&Rfc3339).ok())
        .unwrap_or_else(|| "unbounded".to_owned());
    let (mut eligible, mut inspected, mut unavailable, mut capped, mut skipped_budget) =
        (0_usize, 0_usize, 0_usize, 0_usize, 0_usize);
    for cov in &report.coverage {
        eligible = eligible.saturating_add(cov.eligible_sessions);
        inspected = inspected.saturating_add(cov.inspected_sessions);
        unavailable = unavailable.saturating_add(cov.unavailable_sessions);
        capped = capped.saturating_add(cov.bytes_capped_sessions);
        skipped_budget = skipped_budget.saturating_add(cov.skipped_budget_sessions);
    }
    writeln!(
        out,
        "mode={} hits={} since={} before={} sessions_truncated={} results_truncated={} elapsed_limit={} cancelled={} eligible={} inspected={} unavailable={} capped={} skipped_budget={}",
        text_search_mode_str(report.mode),
        report.hits.len(),
        since_str,
        before_str,
        report.sessions_truncated,
        report.results_truncated,
        report.elapsed_limit_reached,
        report.cancelled,
        eligible,
        inspected,
        unavailable,
        capped,
        skipped_budget
    )?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_census_accepts_only_a_structured_request_and_renderer_flag() {
        assert!(Cli::try_parse_from([
            "crowprims",
            "recovery-census",
            "--request",
            "/tmp/request.json",
            "--json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "crowprims",
            "recovery-census",
            "--request",
            "/tmp/request.json",
            "--cwd",
            "/work"
        ])
        .is_err());
    }

    #[test]
    fn opencode_and_agy_are_cli_wire_names() {
        for wire in ["opencode", "agy"] {
            let cli =
                Cli::try_parse_from(["crowprims", "list", "--home", "/unused", "--harness", wire]);
            assert!(cli.is_ok(), "failed for {wire}");
        }
    }

    #[test]
    fn markers_preserve_equals_in_the_exact_value() {
        let marker = parse_marker("role=EXAMPLE_ROLE=example-role").unwrap();
        assert_eq!(marker.label, "role");
        assert_eq!(marker.exact, "EXAMPLE_ROLE=example-role");
    }

    #[test]
    fn get_accepts_a_positional_harness_and_shared_filters() {
        let cli = Cli::try_parse_from([
            "crowprims",
            "get",
            "opencode",
            "session-id",
            "--home",
            "/unused",
            "--since-hours",
            "0",
        ]);
        assert!(cli.is_ok());
    }

    #[test]
    fn home_prefix_is_redacted_from_stderr_diagnostics() {
        let redacted = redact_home(
            "source is missing at /sensitive/home/.codex/sessions",
            Path::new("/sensitive/home"),
        );
        assert_eq!(redacted, "source is missing at <home>/.codex/sessions");
        assert!(!redacted.contains("/sensitive/home"));
    }

    #[test]
    fn redaction_leaves_unrelated_messages_alone() {
        let message = "excluded OpenCode session with out-of-range created epoch";
        assert_eq!(redact_home(message, Path::new("/home/user")), message);
        assert_eq!(redact_home(message, Path::new("/")), message);
    }

    #[test]
    fn parse_source_root_preserves_equals_in_path_and_redact_paths_orders_longest_first() {
        let (h, p) = parse_source_root("codex=/synthetic/store/dir=with=equals/").unwrap();
        assert_eq!(h, Harness::Codex);
        assert_eq!(p, PathBuf::from("/synthetic/store/dir=with=equals/"));
        assert!(parse_source_root("no-equals").is_err());
        assert!(parse_source_root("=empty-harness").is_err());
        assert!(parse_source_root("agy=").is_err());
        assert!(parse_source_root("bogus=/tmp").is_err());

        let bases = vec![
            (PathBuf::from("/"), "<root>"),
            (PathBuf::from("/work/prefix/"), "<home>"),
            (PathBuf::from("/work/prefix/sub/"), "<source-root>"),
        ];
        let msg = "read/write missing at /work/prefix/sub/conversation_summaries.db and /work/prefix/.codex";
        let redacted = redact_paths(msg, &bases);
        assert_eq!(
            redacted,
            "read/write missing at <source-root>/conversation_summaries.db and <home>/.codex"
        );
        assert_eq!(
            redact_paths(
                "unrelated /other/path diagnostic",
                &[(PathBuf::from("/"), "<root>")]
            ),
            "unrelated /other/path diagnostic"
        );
    }

    #[test]
    fn since_hours_zero_disables_the_bound() {
        assert_eq!(modified_since(0), Ok(None));
    }

    #[test]
    fn since_hours_small_values_return_about_that_long_ago() {
        let before = OffsetDateTime::now_utc();
        let since = modified_since(1).unwrap().unwrap();
        assert!(since <= before);
        assert!(before - since < Duration::minutes(61));
        assert!(modified_since(168).is_ok());
        assert!(modified_since(8_000_000).is_ok());
    }

    #[test]
    fn since_hours_unrepresentable_values_fail_closed() {
        // u64::MAX and 1e19 overflow before `Duration` exists; 120M and
        // 200M hours subtract past the calendar floor (`time` keeps years
        // down to -9999, so the floor needs ~105.4M hours from 2026).
        for hours in [
            u64::MAX,
            10_000_000_000_000_000_000,
            200_000_000,
            120_000_000,
        ] {
            assert_eq!(
                modified_since(hours),
                Err("--since-hours is too large"),
                "hours={hours}"
            );
        }
    }
}
