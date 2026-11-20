//! Contract baseline and feature-gated protocol adapters for `crowprims-controllers` (`controllers/v0`).
//!
//! Governed by `docs/decisions/ADR-0001-controller-crate-boundary.md`.
//! By default (`default = []`), this crate compiles with zero runtime adapter
//! dependencies. Enable `feature = "codex-app-server"` for the Codex app-server
//! controller adapter (`stdio://` NDJSON and `unix://` RFC 6455 WebSocket-over-UDS).

/// Pinned contract family version identifier for the controller baseline.
pub const CONTRACT_VERSION: &str = "controllers/v0";

/// Pinned semantic validation layer identifier for the controller baseline.
pub const SEMANTIC_LAYER_ID: &str = "controllers/v0-semantics";

/// Pinned semantic validation layer version.
pub const SEMANTIC_LAYER_VERSION: &str = "0.1.0";

#[cfg(feature = "acp")]
pub mod acp;
#[cfg(feature = "claude-stream-json")]
pub mod claude;
#[cfg(feature = "codex-app-server")]
pub mod codex_app_server;
#[cfg(any(
    feature = "codex-app-server",
    feature = "acp",
    feature = "opencode-http",
    feature = "claude-stream-json"
))]
pub mod contract;
#[cfg(feature = "opencode-http")]
pub mod opencode;
#[cfg(any(
    feature = "codex-app-server",
    feature = "acp",
    feature = "opencode-http",
    feature = "claude-stream-json"
))]
pub mod recovery;
#[cfg(any(
    feature = "codex-app-server",
    feature = "acp",
    feature = "opencode-http",
    feature = "claude-stream-json"
))]
pub mod ws_uds;

#[cfg(any(
    feature = "codex-app-server",
    feature = "acp",
    feature = "opencode-http",
    feature = "claude-stream-json"
))]
pub use ws_uds::measure_executable_sha256;
