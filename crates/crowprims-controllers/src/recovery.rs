//! Host-supervisor recovery and serializable fence-ledger state machine (`SEM-C02`, `SEM-C06`, `SEM-C07`).
//!
//! Each controller client (`CodexControllerClient`, `AcpControllerClient`,
//! `OpencodeControllerClient`, `ClaudeControllerClient`) latches
//! `unreconciled_unknown_present` (and, on tracking-table saturation,
//! `safety_capacity_exhausted`) for the lifetime of that client instance.
//!
//! Resetting a client or replacing an owned child process after an [`OutcomeStatus::Unknown`]
//! outcome—or after crashing mid-dispatch—must **never** authorize automatic redispatch of the
//! ambiguous operation. [`HostOperationLedger`] is an **in-memory serializable state machine**
//! (not a storage engine: host journal/file I/O and atomic fsync remain host-owned outside
//! `crowprims-controllers` per `ADR-0001`).
//!
//! # Mandatory Host Persistence Ordering
//!
//! To preserve the no-redispatch invariant across supervisor crashes and process restarts,
//! the host supervisor **must** persist [`HostOperationLedger`] in two write-ahead phases:
//!
//! 1. **Before native I/O:** call [`HostOperationLedger::authorize_dispatch`], which consumes
//!    the single-use authorization fences and records an unsettled in-flight dispatch intent
//!    (or binds a `ReconcileTargetState` request to the current uncertainty epoch), and
//!    **durably commit** the serialized ledger snapshot in the host store *before* invoking
//!    controller `dispatch()`. If committing the pre-I/O snapshot fails, do **not** invoke
//!    `dispatch()`.
//! 2. **After native I/O:** pass the returned [`OperationOutcome`] to
//!    [`HostOperationLedger::record_dispatch_outcome`] (or
//!    [`HostOperationLedger::record_reconciled_target_state`] for accepted reconciliation) and
//!    durably commit the updated ledger snapshot. If the supervisor crashes or loses the
//!    outcome between steps (1) and (2), restoring the step-(1) snapshot preserves the
//!    unsettled attempt (`is_ambiguous_dispatch_pending() == true`) and blocks fresh
//!    state-changing work across restarts and `owner_generation` increments until explicit
//!    reconciliation (`B1a`, `B1b`, `B2`) or verified child-termination replacement (`B3`, `B4`)
//!    completes.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::contract::{
    CapabilityReport, ControllerOperation, LateReason, OperationOutcome, OperationRequest,
    OutcomeReasonCode, OutcomeStatus, ReconciledTargetState,
};
use crate::ws_uds::is_valid_sha256_hex;

/// Maximum entries retained per host fence collection before failing closed.
pub const MAX_HOST_LEDGER_ENTRIES: usize = 4_096;

/// Version tag embedded in serialized [`HostOperationLedger`] snapshots.
pub const LEDGER_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// Maximum byte length permitted for attachment and request identifiers in ledger snapshots.
const MAX_LEDGER_ID_BYTES: usize = 128;

fn is_valid_bounded_id(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= MAX_LEDGER_ID_BYTES
}

/// Required supervisor recovery action when a controller client latches `Unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SupervisorRecoveryAction {
    /// Target supports `reconcile-target-state` and safety-tracking capacity is intact:
    /// run `ReconcileTargetState` (reconnecting the socket at the same `owner_generation`
    /// first if transport framing was desynchronized) and inspect the returned
    /// `ReconciliationSnapshot` before issuing any new operation.
    ReconcileInPlaceOrReplace,
    /// Target does not support `reconcile-target-state` or client safety-tracking capacity
    /// is exhausted: terminate/detach the current attachment, advance `owner_generation`
    /// monotonically via [`HostOperationLedger::advance_owner_generation`], and construct
    /// a fresh client without replaying any consumed claim, delivery, grant, or correlation ID.
    ReplaceAttachmentAndAdvanceGeneration,
}

/// Errors returned by [`HostOperationLedger`] construction, restoration, and lifecycle transitions.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LedgerError {
    /// `attachment_id` was empty, whitespace-only, or exceeded `128` bytes.
    #[error("attachment_id must be non-empty and at most {MAX_LEDGER_ID_BYTES} bytes")]
    InvalidAttachmentId,
    /// Initial `owner_generation` was zero (`attachment-handle/v0` requires `>= 1`).
    #[error("initial owner_generation must be >= 1")]
    InvalidInitialGeneration,
    /// `owner_generation` overflowed `u64::MAX`.
    #[error("owner_generation counter overflowed u64::MAX")]
    GenerationOverflow,
    /// Fence tracking table reached [`MAX_HOST_LEDGER_ENTRIES`].
    #[error("host operation ledger capacity ({MAX_HOST_LEDGER_ENTRIES}) exhausted")]
    CapacityExhausted,
    /// Restored snapshot violated [`HostOperationLedger`] state-machine invariants.
    #[error("invalid host operation ledger snapshot: {0}")]
    InvalidSnapshot(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnsettledDispatchIntent {
    request_id: String,
    attachment_generation: u64,
    operation: ControllerOperation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedHostOperationLedger {
    schema_version: u32,
    attachment_id: String,
    current_owner_generation: u64,
    explicit_unknown_latched: bool,
    explicit_unknown_since_generation: Option<u64>,
    unsettled_dispatch: Option<UnsettledDispatchIntent>,
    uncertainty_epoch: u64,
    pending_reconcile_epochs: BTreeMap<String, u64>,
    consumed_dispatch_requests: BTreeSet<String>,
    consumed_reconcile_requests: BTreeSet<String>,
    consumed_claims: BTreeSet<String>,
    consumed_deliveries: BTreeSet<String>,
    consumed_grants: BTreeSet<String>,
    dispatched_correlations: BTreeSet<String>,
}

/// In-memory serializable host-supervisor fence state machine retained across controller
/// client resets and owned-child replacements (`SEM-C02`, `SEM-C06`, `SEM-C07`).
///
/// Deserialization validates all generation, capacity, unsettled-intent, and epoch invariants
/// and fails closed on corrupted or unsupported snapshots. Host storage durability and atomic
/// commit ordering are owned by the host supervisor outside `crowprims-controllers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SavedHostOperationLedger")]
pub struct HostOperationLedger {
    schema_version: u32,
    attachment_id: String,
    current_owner_generation: u64,
    explicit_unknown_latched: bool,
    explicit_unknown_since_generation: Option<u64>,
    unsettled_dispatch: Option<UnsettledDispatchIntent>,
    uncertainty_epoch: u64,
    pending_reconcile_epochs: BTreeMap<String, u64>,
    consumed_dispatch_requests: BTreeSet<String>,
    consumed_reconcile_requests: BTreeSet<String>,
    consumed_claims: BTreeSet<String>,
    consumed_deliveries: BTreeSet<String>,
    consumed_grants: BTreeSet<String>,
    dispatched_correlations: BTreeSet<String>,
}

impl SavedHostOperationLedger {
    fn validate(&self) -> Result<(), LedgerError> {
        if self.schema_version != LEDGER_SNAPSHOT_SCHEMA_VERSION {
            return Err(LedgerError::InvalidSnapshot(format!(
                "unsupported schema_version {} (expected {LEDGER_SNAPSHOT_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        if !is_valid_bounded_id(&self.attachment_id) {
            return Err(LedgerError::InvalidSnapshot(
                "attachment_id must be non-empty and <= 128 bytes".to_string(),
            ));
        }
        if self.current_owner_generation == 0 {
            return Err(LedgerError::InvalidSnapshot(
                "current_owner_generation must be >= 1".to_string(),
            ));
        }
        if self.explicit_unknown_latched != self.explicit_unknown_since_generation.is_some() {
            return Err(LedgerError::InvalidSnapshot(
                "explicit_unknown_latched and explicit_unknown_since_generation must agree"
                    .to_string(),
            ));
        }
        if let Some(ambig_gen) = self.explicit_unknown_since_generation {
            if ambig_gen == 0 || ambig_gen > self.current_owner_generation {
                return Err(LedgerError::InvalidSnapshot(
                    "explicit_unknown_since_generation out of range".to_string(),
                ));
            }
        }
        if self.consumed_dispatch_requests.len() > MAX_HOST_LEDGER_ENTRIES
            || self
                .consumed_dispatch_requests
                .iter()
                .any(|id| !is_valid_bounded_id(id))
        {
            return Err(LedgerError::InvalidSnapshot(
                "consumed_dispatch_requests invalid or exceeds capacity".to_string(),
            ));
        }
        if let Some(ref unsettled) = self.unsettled_dispatch {
            if !is_valid_bounded_id(&unsettled.request_id) {
                return Err(LedgerError::InvalidSnapshot(
                    "unsettled_dispatch.request_id must be non-empty and <= 128 bytes".to_string(),
                ));
            }
            if unsettled.attachment_generation != self.current_owner_generation {
                return Err(LedgerError::InvalidSnapshot(
                    "unsettled_dispatch.attachment_generation must match current_owner_generation"
                        .to_string(),
                ));
            }
            if unsettled.operation == ControllerOperation::ReconcileTargetState {
                return Err(LedgerError::InvalidSnapshot(
                    "unsettled_dispatch.operation cannot be ReconcileTargetState".to_string(),
                ));
            }
            if !self
                .consumed_dispatch_requests
                .contains(&unsettled.request_id)
            {
                return Err(LedgerError::InvalidSnapshot(
                    "unsettled_dispatch.request_id must be present in consumed_dispatch_requests"
                        .to_string(),
                ));
            }
        }
        if (self.explicit_unknown_latched || self.unsettled_dispatch.is_some())
            && self.uncertainty_epoch == 0
        {
            return Err(LedgerError::InvalidSnapshot(
                "uncertainty_epoch must be >= 1 when ambiguity or unsettled dispatch is active"
                    .to_string(),
            ));
        }
        self.validate_fence_sets()
    }

    fn validate_fence_sets(&self) -> Result<(), LedgerError> {
        for (name, set) in [
            ("consumed_claims", &self.consumed_claims),
            ("consumed_deliveries", &self.consumed_deliveries),
            ("consumed_grants", &self.consumed_grants),
            ("dispatched_correlations", &self.dispatched_correlations),
        ] {
            if set.len() > MAX_HOST_LEDGER_ENTRIES {
                return Err(LedgerError::InvalidSnapshot(format!(
                    "{name} exceeds MAX_HOST_LEDGER_ENTRIES ({MAX_HOST_LEDGER_ENTRIES})"
                )));
            }
            if set.iter().any(|entry| entry.trim().is_empty()) {
                return Err(LedgerError::InvalidSnapshot(format!(
                    "{name} contains an empty identifier"
                )));
            }
        }
        if self.consumed_reconcile_requests.len() > MAX_HOST_LEDGER_ENTRIES
            || self
                .consumed_reconcile_requests
                .iter()
                .any(|id| !is_valid_bounded_id(id))
        {
            return Err(LedgerError::InvalidSnapshot(
                "consumed_reconcile_requests invalid or exceeds capacity".to_string(),
            ));
        }
        if self
            .consumed_reconcile_requests
            .len()
            .saturating_add(self.pending_reconcile_epochs.len())
            > MAX_HOST_LEDGER_ENTRIES
            || self.pending_reconcile_epochs.iter().any(|(id, epoch)| {
                !is_valid_bounded_id(id)
                    || self.consumed_reconcile_requests.contains(id)
                    || *epoch > self.uncertainty_epoch
            })
        {
            return Err(LedgerError::InvalidSnapshot(
                "pending_reconcile_epochs invalid, overlaps consumed set, or exceeds capacity/epoch"
                    .to_string(),
            ));
        }
        if self.consumed_dispatch_requests.iter().any(|id| {
            self.consumed_reconcile_requests.contains(id)
                || self.pending_reconcile_epochs.contains_key(id)
        }) {
            return Err(LedgerError::InvalidSnapshot(
                "consumed_dispatch_requests overlaps reconcile request-id sets".to_string(),
            ));
        }
        Ok(())
    }
}

impl TryFrom<SavedHostOperationLedger> for HostOperationLedger {
    type Error = LedgerError;

    fn try_from(saved: SavedHostOperationLedger) -> Result<Self, Self::Error> {
        saved.validate()?;
        Ok(Self {
            schema_version: saved.schema_version,
            attachment_id: saved.attachment_id,
            current_owner_generation: saved.current_owner_generation,
            explicit_unknown_latched: saved.explicit_unknown_latched,
            explicit_unknown_since_generation: saved.explicit_unknown_since_generation,
            unsettled_dispatch: saved.unsettled_dispatch,
            uncertainty_epoch: saved.uncertainty_epoch,
            pending_reconcile_epochs: saved.pending_reconcile_epochs,
            consumed_dispatch_requests: saved.consumed_dispatch_requests,
            consumed_reconcile_requests: saved.consumed_reconcile_requests,
            consumed_claims: saved.consumed_claims,
            consumed_deliveries: saved.consumed_deliveries,
            consumed_grants: saved.consumed_grants,
            dispatched_correlations: saved.dispatched_correlations,
        })
    }
}

impl HostOperationLedger {
    /// Creates a new host ledger state machine for `attachment_id` starting at `initial_generation`.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError::InvalidAttachmentId`] if `attachment_id` is empty or exceeds `128`
    /// bytes, or [`LedgerError::InvalidInitialGeneration`] if `initial_generation == 0`.
    pub fn new(
        attachment_id: impl Into<String>,
        initial_generation: u64,
    ) -> Result<Self, LedgerError> {
        let attachment_id = attachment_id.into();
        if !is_valid_bounded_id(&attachment_id) {
            return Err(LedgerError::InvalidAttachmentId);
        }
        if initial_generation == 0 {
            return Err(LedgerError::InvalidInitialGeneration);
        }
        Ok(Self {
            schema_version: LEDGER_SNAPSHOT_SCHEMA_VERSION,
            attachment_id,
            current_owner_generation: initial_generation,
            explicit_unknown_latched: false,
            explicit_unknown_since_generation: None,
            unsettled_dispatch: None,
            uncertainty_epoch: 0,
            pending_reconcile_epochs: BTreeMap::new(),
            consumed_dispatch_requests: BTreeSet::new(),
            consumed_reconcile_requests: BTreeSet::new(),
            consumed_claims: BTreeSet::new(),
            consumed_deliveries: BTreeSet::new(),
            consumed_grants: BTreeSet::new(),
            dispatched_correlations: BTreeSet::new(),
        })
    }

    /// Restores and validates a [`HostOperationLedger`] from a JSON snapshot previously emitted
    /// via `serde_json`.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError::InvalidSnapshot`] if the JSON is malformed or fails invariant checks.
    pub fn from_saved_json(raw: &str) -> Result<Self, LedgerError> {
        serde_json::from_str(raw).map_err(|e| LedgerError::InvalidSnapshot(e.to_string()))
    }

    /// Returns the attachment identifier bound to this ledger.
    #[must_use]
    pub fn attachment_id(&self) -> &str {
        &self.attachment_id
    }

    /// Returns the current active `owner_generation` for the attachment.
    #[must_use]
    pub const fn current_owner_generation(&self) -> u64 {
        self.current_owner_generation
    }

    /// Returns `true` if a pre-I/O authorized dispatch has not yet settled or a prior dispatch
    /// entered [`OutcomeStatus::Unknown`] without completing target-state reconciliation or
    /// verified replacement recovery.
    #[must_use]
    pub const fn is_ambiguous_dispatch_pending(&self) -> bool {
        self.explicit_unknown_latched || self.unsettled_dispatch.is_some()
    }

    /// Returns `true` if a state-changing request was authorized via [`Self::authorize_dispatch`]
    /// and awaits post-I/O settlement via [`Self::record_dispatch_outcome`].
    #[must_use]
    pub const fn has_unsettled_dispatch(&self) -> bool {
        self.unsettled_dispatch.is_some()
    }

    fn effective_ambiguous_generation(&self) -> Option<u64> {
        match (
            self.explicit_unknown_since_generation,
            self.unsettled_dispatch
                .as_ref()
                .map(|u| u.attachment_generation),
        ) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn latch_unknown_at_generation(&mut self, generation: u64) {
        self.explicit_unknown_latched = true;
        self.explicit_unknown_since_generation = Some(
            self.explicit_unknown_since_generation
                .map_or(generation, |prev| prev.max(generation)),
        );
        self.uncertainty_epoch = self.uncertainty_epoch.saturating_add(1);
    }

    fn retire_one_pending_reconcile(&mut self, request_id: &str) -> Option<u64> {
        let epoch = self.pending_reconcile_epochs.remove(request_id)?;
        self.consumed_reconcile_requests
            .insert(request_id.to_string());
        Some(epoch)
    }

    fn retire_all_pending_reconciles(&mut self) {
        let pending = std::mem::take(&mut self.pending_reconcile_epochs);
        for (req_id, _) in pending {
            self.consumed_reconcile_requests.insert(req_id);
        }
    }

    fn is_request_id_used(&self, request_id: &str) -> bool {
        self.consumed_dispatch_requests.contains(request_id)
            || self.consumed_reconcile_requests.contains(request_id)
            || self.pending_reconcile_epochs.contains_key(request_id)
    }

    /// Classifies the required host recovery workflow when a client enters `Unknown`.
    #[must_use]
    pub const fn classify_unknown_recovery(
        capability: &CapabilityReport,
        safety_capacity_exhausted: bool,
    ) -> SupervisorRecoveryAction {
        if !safety_capacity_exhausted && capability.operations.reconcile_target_state.supported {
            SupervisorRecoveryAction::ReconcileInPlaceOrReplace
        } else {
            SupervisorRecoveryAction::ReplaceAttachmentAndAdvanceGeneration
        }
    }

    /// Advances `current_owner_generation` monotonically for a replacement child or
    /// re-bound attachment while preserving all consumed claim, delivery, grant,
    /// correlation, and ambiguity fences. Any unsettled pre-I/O dispatch from the prior
    /// generation is promoted into a latched `Unknown` fence so lost outcomes across
    /// supervisor restarts or watchdog replacements can never bypass recovery.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError::GenerationOverflow`] if `current_owner_generation == u64::MAX`.
    pub fn advance_owner_generation(&mut self) -> Result<u64, LedgerError> {
        let next = self
            .current_owner_generation
            .checked_add(1)
            .ok_or(LedgerError::GenerationOverflow)?;
        if let Some(unsettled) = self.unsettled_dispatch.take() {
            self.latch_unknown_at_generation(unsettled.attachment_generation);
        }
        self.retire_all_pending_reconciles();
        self.current_owner_generation = next;
        Ok(next)
    }

    /// Records the [`OperationOutcome`] returned by a controller dispatch, settling the
    /// matching pre-I/O intent on definite outcomes or latching ambiguity whenever
    /// [`OutcomeStatus::Unknown`] is observed (`SEM-C02`, `SEM-C06`).
    ///
    /// Late [`OutcomeStatus::Unknown`] outcomes arriving from an already-superseded generation
    /// (`outcome.attachment_generation < current_owner_generation`) still latch ambiguity
    /// before returning [`OutcomeReasonCode::GenerationMismatchPreIo`], ensuring watchdog
    /// generation advances never lose an `Unknown` fence.
    ///
    /// # Errors
    ///
    /// Returns [`OutcomeReasonCode::TargetMismatchPreIo`] if `outcome.attachment_id` does not
    /// match this ledger, [`OutcomeReasonCode::GenerationMismatchPreIo`] if
    /// `outcome.attachment_generation` does not match [`Self::current_owner_generation`], or
    /// [`OutcomeReasonCode::DigestMismatchPreIo`] if a definite outcome does not match the
    /// active unsettled pre-I/O dispatch `(request_id, attachment_generation, operation)`.
    pub fn record_dispatch_outcome(
        &mut self,
        outcome: &OperationOutcome,
    ) -> Result<(), OutcomeReasonCode> {
        if outcome.attachment_id != self.attachment_id {
            return Err(OutcomeReasonCode::TargetMismatchPreIo);
        }
        if outcome.attachment_generation == 0
            || outcome.attachment_generation > self.current_owner_generation
        {
            return Err(OutcomeReasonCode::GenerationMismatchPreIo);
        }
        if outcome.outcome == OutcomeStatus::Unknown {
            if !is_valid_bounded_id(&outcome.request_id) {
                self.latch_unknown_at_generation(outcome.attachment_generation);
                return Err(OutcomeReasonCode::DigestMismatchPreIo);
            }
            if outcome.operation == ControllerOperation::ReconcileTargetState {
                let _ = self.retire_one_pending_reconcile(&outcome.request_id);
            } else if self.unsettled_dispatch.as_ref().is_some_and(|u| {
                u.request_id == outcome.request_id
                    && u.attachment_generation == outcome.attachment_generation
                    && u.operation == outcome.operation
            }) {
                self.unsettled_dispatch = None;
            }
            self.latch_unknown_at_generation(outcome.attachment_generation);
            if outcome.attachment_generation != self.current_owner_generation {
                return Err(OutcomeReasonCode::GenerationMismatchPreIo);
            }
            return Ok(());
        }
        if outcome.attachment_generation != self.current_owner_generation {
            return Err(OutcomeReasonCode::GenerationMismatchPreIo);
        }
        if !is_valid_bounded_id(&outcome.request_id) {
            return Err(OutcomeReasonCode::DigestMismatchPreIo);
        }
        if outcome.operation == ControllerOperation::ReconcileTargetState {
            if !self
                .pending_reconcile_epochs
                .contains_key(&outcome.request_id)
            {
                return Err(OutcomeReasonCode::DigestMismatchPreIo);
            }
            if outcome.outcome == OutcomeStatus::NotSent && outcome.native_io_performed {
                let _ = self.retire_one_pending_reconcile(&outcome.request_id);
                self.latch_unknown_at_generation(outcome.attachment_generation);
                return Err(OutcomeReasonCode::DigestMismatchPreIo);
            }
            if outcome.outcome != OutcomeStatus::Accepted {
                let _ = self.retire_one_pending_reconcile(&outcome.request_id);
            }
            return Ok(());
        }
        let matches_unsettled = self.unsettled_dispatch.as_ref().is_some_and(|u| {
            u.request_id == outcome.request_id
                && u.attachment_generation == outcome.attachment_generation
                && u.operation == outcome.operation
        });
        if !matches_unsettled {
            if outcome.outcome == OutcomeStatus::NotSent && outcome.native_io_performed {
                self.latch_unknown_at_generation(outcome.attachment_generation);
            }
            return Err(OutcomeReasonCode::DigestMismatchPreIo);
        }
        if outcome.outcome == OutcomeStatus::NotSent && outcome.native_io_performed {
            self.unsettled_dispatch = None;
            self.latch_unknown_at_generation(outcome.attachment_generation);
            return Err(OutcomeReasonCode::DigestMismatchPreIo);
        }
        self.unsettled_dispatch = None;
        Ok(())
    }

    /// Clears ambiguity after an accepted [`ControllerOperation::ReconcileTargetState`]
    /// outcome and absorbs all snapshot-observed turn and queue correlation identifiers into
    /// the no-redispatch set (`SEM-C06`).
    ///
    /// Reconciliation request IDs are strictly single-use across authorization, error, and
    /// settlement paths. Whenever ambiguity is active (`self.is_ambiguous_dispatch_pending()`),
    /// `outcome.request_id` **must** have been authorized via [`Self::authorize_dispatch`]
    /// during the *current* uncertainty epoch—so replayed or delayed snapshots started prior to
    /// the latest `Unknown` can never clear newer uncertainty.
    ///
    /// # Errors
    ///
    /// Returns a pre-I/O [`OutcomeReasonCode`] if `outcome` belongs to another attachment or
    /// generation, reuses or omits a current-epoch reconciliation `request_id`, is not an
    /// accepted `ReconcileTargetState` carrying a non-`Unknown` `ReconciliationSnapshot`, or
    /// would exceed [`MAX_HOST_LEDGER_ENTRIES`].
    pub fn record_reconciled_target_state(
        &mut self,
        outcome: &OperationOutcome,
    ) -> Result<(), OutcomeReasonCode> {
        if outcome.attachment_id != self.attachment_id {
            return Err(OutcomeReasonCode::TargetMismatchPreIo);
        }
        if outcome.attachment_generation != self.current_owner_generation {
            return Err(OutcomeReasonCode::GenerationMismatchPreIo);
        }
        if outcome.operation != ControllerOperation::ReconcileTargetState
            || !is_valid_bounded_id(&outcome.request_id)
            || self
                .consumed_dispatch_requests
                .contains(&outcome.request_id)
        {
            return Err(OutcomeReasonCode::DigestMismatchPreIo);
        }
        if self
            .consumed_reconcile_requests
            .contains(&outcome.request_id)
        {
            return Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo);
        }
        let started_epoch = self.retire_one_pending_reconcile(&outcome.request_id);
        if started_epoch.is_none()
            && self
                .consumed_reconcile_requests
                .len()
                .saturating_add(self.pending_reconcile_epochs.len())
                >= MAX_HOST_LEDGER_ENTRIES
        {
            return Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo);
        }
        if outcome.outcome != OutcomeStatus::Accepted {
            return Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo);
        }
        if self.is_ambiguous_dispatch_pending() {
            if started_epoch != Some(self.uncertainty_epoch) {
                return Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo);
            }
        } else if let Some(epoch) = started_epoch {
            if epoch != self.uncertainty_epoch {
                return Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo);
            }
        }
        let Some(snapshot) = &outcome.reconciliation_snapshot else {
            return Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo);
        };
        if snapshot.thread_status == ReconciledTargetState::Unknown {
            return Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo);
        }
        let mut unique_new = BTreeSet::new();
        for id in snapshot
            .observed_turn_client_ids
            .iter()
            .chain(snapshot.queued_client_correlation_ids.iter())
        {
            if !id.trim().is_empty() && !self.dispatched_correlations.contains(id) {
                unique_new.insert(id.clone());
            }
        }
        if self
            .dispatched_correlations
            .len()
            .saturating_add(unique_new.len())
            > MAX_HOST_LEDGER_ENTRIES
        {
            return Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo);
        }
        self.consumed_reconcile_requests
            .insert(outcome.request_id.clone());
        self.retire_all_pending_reconciles();
        self.dispatched_correlations.extend(unique_new);
        self.explicit_unknown_latched = false;
        self.explicit_unknown_since_generation = None;
        self.unsettled_dispatch = None;
        Ok(())
    }

    /// Clears ambiguity for owned-child harnesses whose protocol does not expose
    /// `reconcile-target-state` (`capability.operations.reconcile_target_state.supported == false`),
    /// **only** after the host supervisor has terminated the prior child (`prior_child_terminated == true`)
    /// and advanced `owner_generation` past the generation in which ambiguity occurred.
    ///
    /// Targets that support `reconcile-target-state` (`B1a`, `B1b`, `B2`) must reconcile via
    /// [`Self::record_reconciled_target_state`] instead and are rejected here.
    ///
    /// # Errors
    ///
    /// Returns [`OutcomeReasonCode::GenerationMismatchPreIo`] if `verified_generation` does not
    /// match [`Self::current_owner_generation`] or has not advanced beyond the ambiguous
    /// generation, or [`OutcomeReasonCode::UnreconciledPriorUnknownPreIo`] if
    /// `!prior_child_terminated` or `reconcile-target-state` is supported by `capability`.
    pub fn record_verified_replacement_recovery(
        &mut self,
        capability: &CapabilityReport,
        verified_generation: u64,
        prior_child_terminated: bool,
    ) -> Result<(), OutcomeReasonCode> {
        if verified_generation != self.current_owner_generation {
            return Err(OutcomeReasonCode::GenerationMismatchPreIo);
        }
        if !prior_child_terminated || capability.operations.reconcile_target_state.supported {
            return Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo);
        }
        if let Some(ambig_gen) = self.effective_ambiguous_generation() {
            if verified_generation <= ambig_gen {
                return Err(OutcomeReasonCode::GenerationMismatchPreIo);
            }
        }
        self.explicit_unknown_latched = false;
        self.explicit_unknown_since_generation = None;
        self.unsettled_dispatch = None;
        self.retire_all_pending_reconciles();
        Ok(())
    }

    /// Validates and records `req` in the write-ahead ledger state before controller `dispatch()`.
    ///
    /// For `ReconcileTargetState`, binds `req.request_id` to the current `uncertainty_epoch`.
    /// For state-changing operations, rejects stale generations, any unsettled or unreconciled
    /// prior dispatch, replayed `request_id` / `claim_id` / `delivery_id` fences, and blind retries
    /// of previously dispatched `client_correlation_id` values, then records
    /// `(req.request_id, attachment_generation, req.operation)` as the active unsettled pre-I/O
    /// attempt until [`Self::record_dispatch_outcome`] settles it.
    ///
    /// # Errors
    ///
    /// Returns the pre-I/O [`OutcomeReasonCode`] explaining why dispatch must not proceed.
    pub fn authorize_dispatch(&mut self, req: &OperationRequest) -> Result<(), OutcomeReasonCode> {
        if req.attachment_id != self.attachment_id {
            return Err(OutcomeReasonCode::TargetMismatchPreIo);
        }
        if req.attachment_generation != self.current_owner_generation {
            return Err(OutcomeReasonCode::GenerationMismatchPreIo);
        }
        if !is_valid_bounded_id(&req.request_id) {
            return Err(OutcomeReasonCode::DigestMismatchPreIo);
        }
        if req.operation == ControllerOperation::ReconcileTargetState {
            if self.is_request_id_used(&req.request_id) {
                return Err(OutcomeReasonCode::DigestMismatchPreIo);
            }
            if self
                .consumed_reconcile_requests
                .len()
                .saturating_add(self.pending_reconcile_epochs.len())
                >= MAX_HOST_LEDGER_ENTRIES
            {
                return Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo);
            }
            self.pending_reconcile_epochs
                .insert(req.request_id.clone(), self.uncertainty_epoch);
            return Ok(());
        }
        if self.is_ambiguous_dispatch_pending() {
            let recovery_rejoin_allowed = req.operation
                == ControllerOperation::RejoinOwnedAttachment
                && self.unsettled_dispatch.is_none()
                && self
                    .effective_ambiguous_generation()
                    .is_some_and(|ambig_gen| req.attachment_generation > ambig_gen);
            if !recovery_rejoin_allowed {
                return Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo);
            }
        }
        let Some(auth) = &req.authorization else {
            return Err(OutcomeReasonCode::DigestMismatchPreIo);
        };
        if auth.attachment_generation != self.current_owner_generation {
            return Err(OutcomeReasonCode::GenerationMismatchPreIo);
        }
        if !auth.durable_fence_committed
            || auth.operation_grant != req.operation
            || auth.claim_id.trim().is_empty()
            || auth.delivery_id.trim().is_empty()
            || !is_valid_sha256_hex(&auth.content_sha256)
            || self.is_request_id_used(&req.request_id)
            || self.consumed_claims.contains(&auth.claim_id)
            || self.consumed_deliveries.contains(&auth.delivery_id)
        {
            return Err(OutcomeReasonCode::DigestMismatchPreIo);
        }
        if let Some(inp) = &req.input {
            if inp.client_correlation_id.trim().is_empty() {
                return Err(OutcomeReasonCode::DigestMismatchPreIo);
            }
            if self
                .dispatched_correlations
                .contains(&inp.client_correlation_id)
            {
                return Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo);
            }
        }
        if self.consumed_dispatch_requests.len() >= MAX_HOST_LEDGER_ENTRIES
            || self.consumed_claims.len() >= MAX_HOST_LEDGER_ENTRIES
            || self.consumed_deliveries.len() >= MAX_HOST_LEDGER_ENTRIES
            || self.dispatched_correlations.len() >= MAX_HOST_LEDGER_ENTRIES
        {
            return Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo);
        }
        self.consumed_dispatch_requests
            .insert(req.request_id.clone());
        self.consumed_claims.insert(auth.claim_id.clone());
        self.consumed_deliveries.insert(auth.delivery_id.clone());
        if let Some(inp) = &req.input {
            self.dispatched_correlations
                .insert(inp.client_correlation_id.clone());
        }
        self.unsettled_dispatch = Some(UnsettledDispatchIntent {
            request_id: req.request_id.clone(),
            attachment_generation: self.current_owner_generation,
            operation: req.operation,
        });
        self.uncertainty_epoch = self.uncertainty_epoch.saturating_add(1);
        Ok(())
    }

    /// Validates and consumes `grant_id` for `attachment_generation` across client resets
    /// and child replacements (`SEM-C07`, `SEM-C08`).
    ///
    /// # Errors
    ///
    /// Returns [`LateReason::GenerationStale`] if `attachment_generation` does not match
    /// [`Self::current_owner_generation`] or `grant_id` was already consumed, or
    /// [`LateReason::RequestCancelled`] if `grant_id` is empty or ledger capacity is full.
    pub fn authorize_callback_grant(
        &mut self,
        attachment_generation: u64,
        grant_id: &str,
    ) -> Result<(), LateReason> {
        if attachment_generation != self.current_owner_generation {
            return Err(LateReason::GenerationStale);
        }
        if grant_id.trim().is_empty() || self.consumed_grants.len() >= MAX_HOST_LEDGER_ENTRIES {
            return Err(LateReason::RequestCancelled);
        }
        if !self.consumed_grants.insert(grant_id.to_string()) {
            return Err(LateReason::GenerationStale);
        }
        Ok(())
    }
}
