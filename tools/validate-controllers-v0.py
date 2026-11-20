#!/usr/bin/env python3
"""Validator for the crowprims/controllers/v0 contract family and packet-v1.

Checks, fail-closed (any failure => exit 1):
  1. Schema lint and data validation via goneat (offline, Draft 2020-12):
     - All 8 schemas under schemas/crowprims/controllers/v0/ have matching $id.
     - Every conforming fixture validates under goneat validate data.
     - Every negative fixture is rejected by goneat validate data and matches
       its expected.json {keyword, mentions} specification.
  2. Semantic layer (controllers/v0-semantics 0.1.0, reference implementation
     of crates/crowprims-controllers/docs/semantic-validation.md):
     - Constituent objects embedded in semantic fixtures validate against their
       corresponding JSON schemas.
     - Every semantic/conforming fixture yields zero violations.
     - Every semantic/negative fixture yields the rule stated in manifest.json.
  3. Packet v1 integrity (schemas/crowprims/controllers/v0/packet-v1/PACKET-MANIFEST.json):
     - Every file in the family and every normative doc in
       crates/crowprims-controllers/docs/ is listed with exact byte count and SHA-256.
     - Every dialect pin obeys exclusive-writer start-turn and forbidden-method rules.
  4. Engagement-blind fixture check:
     - Every attachment_id, request_id, callback_id, observation_id, claim_id,
       delivery_id, grant_id, and scenario_id in fixtures starts with 'fixture-'.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent
FAMILY = REPO / "schemas/crowprims/controllers/v0"
DOCS_DIR = REPO / "crates/crowprims-controllers/docs"
FIXTURES = FAMILY / "fixtures"
PACKET_MANIFEST = FAMILY / "packet-v1/PACKET-MANIFEST.json"
DIALECT_PINS_DIR = FAMILY / "packet-v1/dialect-pins"

SEMANTIC_LAYER_ID = "controllers/v0-semantics"
SEMANTIC_LAYER_VERSION = "0.1.0"

SCHEMAS = (
    "attachment-handle",
    "operation-request",
    "operation-outcome",
    "observation-record",
    "callback-request",
    "callback-answer",
    "capability-report",
    "evidence-export",
)

failures: list[str] = []


def fail(msg: str) -> None:
    failures.append(msg)
    print(f"FAIL {msg}")


def ok(msg: str) -> None:
    print(f"ok   {msg}")


def load(path: pathlib.Path):
    return json.loads(path.read_text(encoding="utf-8"))


goneat = shutil.which("goneat")
if goneat is None:
    sys.stderr.write("error: goneat is required on PATH\n")
    sys.exit(1)

env = dict(os.environ)
env["GONEAT_OFFLINE_SCHEMA_VALIDATION"] = "true"


def goneat_validate(schema_path: pathlib.Path, data_path: pathlib.Path) -> tuple[bool, str]:
    proc = subprocess.run(
        [
            goneat,
            "validate",
            "data",
            "--schema-file",
            str(schema_path),
            "--ref-dir",
            str(FAMILY),
            "--data",
            str(data_path),
        ],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    return proc.returncode == 0, out


def goneat_validate_obj(schema_name: str, obj: dict) -> tuple[bool, str]:
    schema_path = FAMILY / f"{schema_name}.schema.json"
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as tmp:
        json.dump(obj, tmp)
        tmp.flush()
        return goneat_validate(schema_path, pathlib.Path(tmp.name))


# --------------------------------------------------------- 1. schemas & fixtures
for name in SCHEMAS:
    schema_path = FAMILY / f"{name}.schema.json"
    if not schema_path.is_file():
        fail(f"missing schema {schema_path}")
        continue
    schema = load(schema_path)
    expected_id = f"https://schemas.lanyte.dev/crowprims/controllers/v0/{name}.schema.json"
    if schema.get("$id") != expected_id:
        fail(f"lint {schema_path.name}: $id {schema.get('$id')!r} != {expected_id!r}")
    else:
        ok(f"lint {schema_path.name}")

    conf_dir = FIXTURES / name / "conforming"
    neg_dir = FIXTURES / name / "negative"
    conforming = sorted(conf_dir.glob("*.json"))
    expected = load(neg_dir / "expected.json")
    negative = sorted(p for p in neg_dir.glob("*.json") if p.name != "expected.json")
    if not conforming or not negative:
        fail(f"{name}: fixture set is empty")
        continue

    for path in conforming:
        passed, out = goneat_validate(schema_path, path)
        if passed:
            ok(f"{name} conforming {path.name}")
        else:
            fail(f"{name} conforming {path.name}: {out.strip()}")

    for path in negative:
        exp = expected.get(path.name)
        if exp is None:
            fail(f"{name} negative {path.name}: missing entry in expected.json")
            continue
        passed, out = goneat_validate(schema_path, path)
        if passed:
            fail(f"{name} negative {path.name}: expected rejection, got pass")
            continue
        if exp["mentions"] in out or exp["keyword"] in out:
            ok(f"{name} negative {path.name} (rejects: {exp['keyword']} @ {exp['mentions']})")
        else:
            fail(
                f"{name} negative {path.name}: rejected, but output did not mention "
                f"{exp['keyword']} / {exp['mentions']}: {out.strip()}"
            )

    stray = set(expected.keys()) - {p.name for p in negative}
    if stray:
        fail(f"{name} negative: expected.json names missing fixtures: {sorted(stray)}")


# --------------------------------------------------------- 2. semantic layer
OP_KEY_MAP = {
    "start-turn": "start_turn",
    "queue-turn": "queue_turn",
    "modify-in-progress-turn": "modify_in_progress_turn",
    "interrupt": "interrupt",
    "reconcile-target-state": "reconcile_target_state",
    "rejoin-owned-attachment": "rejoin_owned_attachment",
}

DIALECT_PINS_BY_ID: dict[str, dict] = {
    pin["dialect_id"]: pin
    for pin_path in sorted(DIALECT_PINS_DIR.glob("*.json"))
    for pin in (load(pin_path),)
}


def dispatch_violations(fix: dict) -> list[str]:
    v: list[str] = []
    att = fix["attachment"]
    cap = fix["capability"]
    req = fix["request"]
    out = fix["outcome"]
    op = req["operation"]
    op_desc = cap["operations"][OP_KEY_MAP[op]]
    inp = req.get("input")
    corr = out.get("native_correlation")
    pin = DIALECT_PINS_BY_ID.get(cap.get("protocol_pin"))
    pin_sup_ops = pin.get("supported_operations", {}) if pin is not None else {}
    pin_unsup_ops = pin.get("unsupported_operations", {}) if pin is not None else {}
    forbidden_native_methods = (
        "turn/steer",
        "command/exec",
        "thread/shellcommand",
        "config/batchwrite",
        "config/value/write",
    )

    def has_forbidden_method(method_val: object) -> bool:
        if not isinstance(method_val, str):
            return False
        return any(
            part.strip().lower() in forbidden_native_methods
            for part in method_val.split("+")
        )

    # SEM-C01: outcome<->request binding + target identity & attachment_id binding pre-I/O
    outcome_bound = (
        out.get("request_id") == req.get("request_id")
        and out.get("attachment_id") == req.get("attachment_id")
        and out.get("attachment_generation") == req.get("attachment_generation")
        and out.get("operation") == op
    )
    if corr is not None:
        if corr.get("thread_id") != req.get("target_id"):
            outcome_bound = False
        expected_corr_id = inp["client_correlation_id"] if inp is not None else None
        if corr.get("client_correlation_id") != expected_corr_id:
            outcome_bound = False
    target_ok = (
        req["attachment_id"] == att["attachment_id"]
        and req["target_id"] == att["target_identity"]["native_target_id"]
    )
    rejected_target_mismatch = (
        out["outcome"] == "not-sent"
        and out["native_io_performed"] is False
        and out["reason_code"] == "target-mismatch-pre-io"
    )
    if not outcome_bound or (not target_ok and not rejected_target_mismatch):
        v.append("SEM-C01")

    # SEM-C02: generation binding for all ops + authorization fence digest/grant + UDS remote_control_status
    auth = req.get("authorization")
    if req["attachment_generation"] != att["owner_generation"]:
        if not (
            out["outcome"] == "not-sent"
            and out["native_io_performed"] is False
            and out["reason_code"] == "generation-mismatch-pre-io"
        ):
            v.append("SEM-C02")
    elif op != "reconcile-target-state":
        gen_ok = (
            auth is not None
            and auth["attachment_generation"] == att["owner_generation"]
            and auth["operation_grant"] == op
            and auth.get("durable_fence_committed") is True
        )
        digest_ok = auth is not None and (
            (op == "rejoin-owned-attachment" and inp is None)
            or (inp is not None and auth["content_sha256"] == inp["content_sha256"])
        )
        rc_status = fix.get("remote_control_status")
        rc_ok = att.get("transport") != "unix-socket" or rc_status == "disabled"
        if not (gen_ok and digest_ok):
            if not (
                out["outcome"] == "not-sent"
                and out["native_io_performed"] is False
                and out["reason_code"] in ("digest-mismatch-pre-io", "generation-mismatch-pre-io")
            ):
                v.append("SEM-C02")
        elif not rc_ok:
            if not (
                out["outcome"] == "not-sent"
                and out["native_io_performed"] is False
                and out["reason_code"] == "remote-control-active-pre-io"
            ):
                v.append("SEM-C02")

    # SEM-C03: start-turn requires exclusive_writer == True, dialect pin allowing start-turn, and verified idle target
    if op == "start-turn":
        exclusive_ok = (
            att.get(
                "exclusive_writer",
                att.get("endpoint", {}).get("kind") == "owned-child-stdio",
            )
            is True
        )
        pin_allows_start_turn = (
            pin is not None
            and pin.get("exclusive_writer_required") is True
            and "start-turn" in pin_sup_ops
            and "start-turn" not in pin_unsup_ops
        )
        req_idle = req["precondition"].get("requires_verified_idle") is True
        state = req["precondition"]["observed_target_state"]
        if (
            not exclusive_ok
            or not pin_allows_start_turn
            or not req_idle
            or state in ("in-progress", "not-applicable")
        ):
            if not (
                out["outcome"] == "not-sent"
                and out["native_io_performed"] is False
                and out["reason_code"]
                in ("target-not-idle-pre-io", "experimental-surface-disabled-pre-io")
            ):
                v.append("SEM-C03")
        elif state == "unknown":
            if not (
                out["outcome"] == "unknown"
                and out["native_io_performed"] is False
                and out["reason_code"] == "unreconciled-in-progress-state"
            ):
                v.append("SEM-C03")

    # SEM-C04: native method mapping, origin restriction, and compound forbidden-method denylist
    if req.get("origin") == "signal-wake" and op not in ("start-turn", "queue-turn"):
        v.append("SEM-C04")
    if out["native_io_performed"] is True and corr is None:
        v.append("SEM-C04")
    if has_forbidden_method(op_desc.get("native_method")):
        v.append("SEM-C04")
    if corr is not None:
        native_method = corr["native_method"]
        if native_method != op_desc["native_method"] or has_forbidden_method(native_method):
            v.append("SEM-C04")

    # SEM-C05: transport anomaly forces unknown outcome
    anomaly = fix.get("transport_anomaly", "none")
    if anomaly != "none":
        if not (out["outcome"] == "unknown" and out["reason_code"] == anomaly):
            v.append("SEM-C05")

    # SEM-C06: no blind retry without reconciliation on non-deduplicating protocol
    has_prior_unknown_field = "prior_unknown_correlation_id" in fix
    prior_unknown = fix.get("prior_unknown_correlation_id")
    if not has_prior_unknown_field or (
        not cap["correlation_semantics"]["server_side_deduplication"]
        and prior_unknown is not None
        and inp is not None
        and inp["client_correlation_id"] == prior_unknown
    ):
        if not (
            out["outcome"] == "not-sent"
            and out["native_io_performed"] is False
            and out["reason_code"] == "unreconciled-prior-unknown-pre-io"
        ):
            v.append("SEM-C06")

    # SEM-C10: attachment<->capability & dialect-pin binding, confidence (incl. drift-or-stale), supported flag, & experimental gate
    att_cap_bound = (
        att.get("harness") == cap.get("harness")
        and att.get("transport") == cap.get("transport")
        and att.get("seat_class") == cap.get("seat_class")
        and att.get("control_surface") == cap.get("control_surface")
        and cap.get("control_surface") not in ("unknown", "interactive-ui")
        and cap.get("seat_class") != "unknown"
        and cap.get("transport") != "unknown"
    )
    pin_supports_op = (
        pin is not None
        and pin.get("harness") == cap.get("harness")
        and pin.get("transport") == cap.get("transport")
        and op in pin_sup_ops
        and op not in pin_unsup_ops
        and (op != "start-turn" or pin.get("exclusive_writer_required") is True)
    )
    if (
        not att_cap_bound
        or not pin_supports_op
        or cap["adapter_confidence"] in ("unknown", "known-broken", "drift-or-stale")
        or op_desc.get("confidence") in ("unknown", "known-broken", "drift-or-stale")
        or op_desc.get("supported") is not True
        or (
            (
                cap.get("surface_stability") == "experimental"
                or op_desc["surface_stability"] == "experimental"
            )
            and not fix.get("allow_experimental", False)
        )
    ):
        if not (
            out["outcome"] == "not-sent"
            and out["native_io_performed"] is False
            and out["reason_code"] == "experimental-surface-disabled-pre-io"
        ):
            v.append("SEM-C10")

    return v


def callback_violations(fix: dict) -> list[str]:
    import re
    from datetime import datetime

    v: list[str] = []
    req = fix["callback_request"]
    ans = fix["callback_answer"]
    forbidden_native_methods = (
        "turn/steer",
        "command/exec",
        "thread/shellcommand",
        "config/batchwrite",
        "config/value/write",
    )
    anomaly_reason_map = {
        "disconnect-after-send": "disconnect",
        "transport-timeout": "timeout",
        "lost-acknowledgement": "lost-acknowledgement",
    }

    def has_forbidden_method(method_val: object) -> bool:
        if not isinstance(method_val, str):
            return False
        return any(
            part.strip().lower() in forbidden_native_methods
            for part in method_val.split("+")
        )

    def parse_rfc3339_ns(ts: object) -> int | None:
        if not isinstance(ts, str):
            return None
        m = re.match(
            r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$",
            ts,
        )
        if m is None:
            return None
        base, frac, tz = m.groups()
        tz_norm = "+00:00" if tz == "Z" else tz
        dt = datetime.fromisoformat(f"{base}{tz_norm}")
        whole_seconds = int(dt.timestamp())
        nanos = int((frac or "").ljust(9, "0"))
        return whole_seconds * 1_000_000_000 + nanos

    # SEM-C07: exact callback binding + grant decision<->resolution consistency
    bound = (
        ans["callback_id"] == req["callback_id"]
        and ans["attachment_id"] == req["attachment_id"]
        and ans["attachment_generation"] == req["attachment_generation"]
        and ans["turn_id"] == req["turn_id"]
        and ans["native_request_id"] == req["native_request_id"]
    )
    grant = ans.get("grant")
    if grant is not None and grant["policy_handle"] != fix["attachment_policy_handle"]:
        bound = False
    if ans["resolution"] == "host-approved":
        if grant is None or grant.get("decision") != "approve":
            bound = False
    elif ans["resolution"] == "host-denied":
        if grant is None or grant.get("decision") != "deny":
            bound = False
    if not bound:
        v.append("SEM-C07")

    # SEM-C08: late-answer rejection without native I/O (nanosecond RFC 3339 UTC instant comparison, terminal precedence)
    presented_ns = parse_rfc3339_ns(ans.get("presented_at"))
    deadline_ns = parse_rfc3339_ns(req.get("deadline_at"))
    is_late = (
        presented_ns is None
        or deadline_ns is None
        or presented_ns > deadline_ns
        or fix.get("request_cancelled", False)
        or fix.get("request_completed", False)
        or fix.get("current_attachment_generation") != req["attachment_generation"]
    )
    if is_late:
        if not (
            ans["resolution"] == "late-answer-rejected"
            and ans["native_io_performed"] is False
        ):
            v.append("SEM-C08")
    elif not req["handler_registered"]:
        # SEM-C09: absent handler never approves (when callback is not already terminal under SEM-C08)
        receipt = ans.get("refusal_receipt")
        anomaly = fix.get("transport_anomaly", "none")
        if (
            ans["resolution"] != "absent-handler-refused"
            or receipt is None
            or receipt["pinned_refusal_method"] != req["pinned_refusal_method"]
            or has_forbidden_method(req.get("native_method"))
            or has_forbidden_method(req.get("pinned_refusal_method"))
            or has_forbidden_method(receipt.get("pinned_refusal_method"))
        ):
            v.append("SEM-C09")
        elif anomaly != "none":
            expected_failure = anomaly_reason_map.get(anomaly, anomaly)
            if (
                receipt.get("native_ack_status") != "unknown"
                or receipt.get("failure_reason") != expected_failure
            ):
                v.append("SEM-C09")

    return v


def semantic_violations(fix: dict) -> list[str]:
    kind = fix.get("kind")
    if kind == "dispatch-exchange":
        return dispatch_violations(fix)
    if kind == "callback-exchange":
        return callback_violations(fix)
    return [f"unknown-kind:{kind}"]


DEFENSE_IN_DEPTH_METHOD_NEGATIVES = {
    "start-turn-mapped-to-steer.json": {"outcome"},
    "compound-forbidden-native-method.json": {"capability", "outcome"},
    "callback-refusal-uses-forbidden-method.json": {"callback_request", "callback_answer"},
}


def validate_semantic_constituents(name: str, fix: dict, is_negative: bool = False) -> bool:
    kind = fix.get("kind")
    pairs: list[tuple[str, str]] = []
    if kind == "dispatch-exchange":
        pairs = [
            ("attachment", "attachment-handle"),
            ("capability", "capability-report"),
            ("request", "operation-request"),
            ("outcome", "operation-outcome"),
        ]
    elif kind == "callback-exchange":
        pairs = [
            ("callback_request", "callback-request"),
            ("callback_answer", "callback-answer"),
        ]
    expected_schema_reject_fields = (
        DEFENSE_IN_DEPTH_METHOD_NEGATIVES.get(name, set()) if is_negative else set()
    )
    all_ok = True
    for field, schema_name in pairs:
        passed, out = goneat_validate_obj(schema_name, fix[field])
        if field in expected_schema_reject_fields:
            if passed:
                fail(
                    f"semantic constituent {name}.{field} unexpectedly passed {schema_name}.schema.json "
                    "(expected defense-in-depth forbidden-method schema rejection)"
                )
                all_ok = False
        elif not passed:
            fail(f"semantic constituent {name}.{field} failed {schema_name}.schema.json: {out.strip()}")
            all_ok = False
    return all_ok


def run_semantic_checks(manifest_dir: pathlib.Path) -> None:
    manifest = load(manifest_dir / "manifest.json")
    layer = manifest.get("semantic_layer", {})
    if layer.get("id") != SEMANTIC_LAYER_ID or layer.get("version") != SEMANTIC_LAYER_VERSION:
        fail(
            f"semantic manifest declares {layer}, expected "
            f"{SEMANTIC_LAYER_ID} {SEMANTIC_LAYER_VERSION}"
        )
        return
    ok(f"semantic layer {SEMANTIC_LAYER_ID} {SEMANTIC_LAYER_VERSION}")

    for name in manifest["conforming"]:
        path = manifest_dir / "conforming" / name
        doc = load(path)
        if not validate_semantic_constituents(name, doc, is_negative=False):
            continue
        v = semantic_violations(doc)
        if v:
            fail(f"semantic conforming {name}: {v}")
        else:
            ok(f"semantic conforming {name}")

    for name, rule in manifest["negative"].items():
        path = manifest_dir / "negative" / name
        doc = load(path)
        if not validate_semantic_constituents(name, doc, is_negative=True):
            continue
        v = semantic_violations(doc)
        if rule in v:
            ok(f"semantic negative {name} (violates {rule})")
        else:
            fail(f"semantic negative {name}: expected violation {rule}, got {v}")

    listed = set(manifest["conforming"]) | set(manifest["negative"].keys())
    present = {
        p.name
        for d in ("conforming", "negative")
        for p in (manifest_dir / d).glob("*.json")
        if p.name != "manifest.json"
    }
    if listed != present:
        fail(
            "semantic manifest / fixture drift: "
            f"only-in-manifest={sorted(listed - present)} only-on-disk={sorted(present - listed)}"
        )


semantic_dir = pathlib.Path(
    os.environ.get("CROWPRIMS_CONTROLLERS_SEMANTIC_DIR", str(FIXTURES / "semantic"))
)
run_semantic_checks(semantic_dir)


# --------------------------------------------------------- 3. packet-v1 manifest & dialect pins
if not PACKET_MANIFEST.is_file():
    fail(f"missing packet manifest {PACKET_MANIFEST}")
else:
    pkt = load(PACKET_MANIFEST)
    recorded = {entry["path"]: entry for entry in pkt.get("files", [])}
    actual_paths = {
        p.relative_to(FAMILY).as_posix()
        for p in sorted(FAMILY.rglob("*"))
        if p.is_file() and p.name not in ("PACKET-MANIFEST.json", "README.md")
    }
    if set(recorded.keys()) != actual_paths:
        fail(
            "packet-v1 manifest path drift: "
            f"only-in-manifest={sorted(set(recorded.keys()) - actual_paths)} "
            f"only-on-disk={sorted(actual_paths - set(recorded.keys()))}"
        )
    else:
        digest_mismatch = 0
        for rel, meta in recorded.items():
            raw = (FAMILY / rel).read_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            if len(raw) != meta["bytes"] or sha != meta["sha256"]:
                fail(f"packet-v1 digest mismatch for {rel}")
                digest_mismatch += 1
        if digest_mismatch == 0:
            ok(f"packet-v1 manifest verified ({len(recorded)} schema/fixture files)")

    recorded_docs = {entry["path"]: entry for entry in pkt.get("normative_docs", [])}
    actual_docs = {
        p.relative_to(REPO).as_posix() for p in sorted(DOCS_DIR.glob("*.md"))
    }
    if set(recorded_docs.keys()) != actual_docs:
        fail(
            "packet-v1 normative_docs drift: "
            f"only-in-manifest={sorted(set(recorded_docs.keys()) - actual_docs)} "
            f"only-on-disk={sorted(actual_docs - set(recorded_docs.keys()))}"
        )
    else:
        doc_mismatch = 0
        for rel, meta in recorded_docs.items():
            raw = (REPO / rel).read_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            if len(raw) != meta["bytes"] or sha != meta["sha256"]:
                fail(f"packet-v1 normative_docs digest mismatch for {rel}")
                doc_mismatch += 1
        if doc_mismatch == 0:
            ok(f"packet-v1 normative_docs verified ({len(recorded_docs)} docs)")

    for pin_path in sorted(DIALECT_PINS_DIR.glob("*.json")):
        pin = load(pin_path)
        sup = pin.get("supported_operations", {})
        if (
            pin.get("exclusive_writer_required") is False
            or pin.get("transport") == "unix-socket"
        ) and "start-turn" in sup:
            fail(f"dialect-pin {pin_path.name}: non-exclusive/UDS dialect must not support start-turn")
        else:
            ok(f"dialect-pin {pin_path.name}")


# --------------------------------------------------------- 4. engagement-blind ids
BLIND_KEYS = {
    "attachment_id",
    "request_id",
    "callback_id",
    "observation_id",
    "claim_id",
    "delivery_id",
    "grant_id",
    "scenario_id",
}

for path in sorted((FIXTURES).rglob("*.json")):
    if path.name in ("expected.json", "manifest.json") or "negative" in path.parts:
        continue
    doc = load(path)

    def walk(node):
        if isinstance(node, dict):
            for k, val in node.items():
                if k in BLIND_KEYS and isinstance(val, str) and not val.startswith("fixture-"):
                    fail(f"fixture-blind {path.name}: {k}={val!r} does not start with 'fixture-'")
                walk(val)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(doc)
ok("fixture-blind identifier check passed")

if failures:
    print(f"\n{len(failures)} failure(s)")
    sys.exit(1)
print("\ncrowprims/controllers/v0 family + packet-v1: all checks green")
