use clap::{Args, Parser, Subcommand, ValueEnum};
use crowprims_sessions::{
    Cancellation, DiscoveryReport, DiscoveryRequest, DriverRegistry, Harness, IdentityMarker,
    IdentitySearchRequest, RecoveryCensusRequest, SearchLimits,
};
use std::collections::BTreeSet;
use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use time::{Duration, OffsetDateTime};

#[derive(Parser)]
#[command(
    name = "crowprims",
    version,
    about = "Observe local coding-harness sessions"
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
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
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
