"""Fail-closed Omega Kaggle evidence contracts for plane2_kaggle_linux_x86_64.

Enforces:
- Pre-registered bundle identity (SHA-256 over source tarballs, corpus manifest,
  kernel spec, and executed script SHA-256).
- Strict `plane_id == "plane2_kaggle_linux_x86_64"` and `host_arch == "x86_64"`,
  explicitly rejecting `plane3_gcp*` and `plane1_mac*` labels on Kaggle artifacts.
- Same-session pairing (`session_id` + identical CPU model + interleaved ABBA/BAAB
  round balance).
- Explicit metric orientation table matching `athena-stats::explicit_metric_orientation`
  (`+1` lower-is-better, `-1` higher-is-better; unknown metrics fail closed).
- Duplicate/missing pair detection and NaN/Inf/bool/negative-leak fail-closed guards.
"""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any, Mapping, Sequence

OMEGA_PROTOCOL_VERSION = "athena-omega-kaggle/1"
EXPECTED_PLANE_ID = "plane2_kaggle_linux_x86_64"
EXPECTED_HOST_ARCH = "x86_64"
FORBIDDEN_PLANE_PREFIXES = ("plane3_gcp", "plane1_mac", "plane3", "plane1")
ALLOWED_ROUND_ORDERS = ("ABBA", "BAAB", "AB", "BA")

# Canonical orientation table:
#   +1 => lower-is-better (latency, CPU, memory, tokens, leak, cost, error)
#   -1 => higher-is-better (closure, recall, precision, F1, TEDS, GriTS, AUTUC, survival)
METRIC_ORIENTATION: dict[str, int] = {
    # Higher-is-better (-1)
    "code_zero_error_closure": -1,
    "code_10lang": -1,
    "math_tier1_valid": -1,
    "math_tier2_ast_sim": -1,
    "teds": -1,
    "s_teds": -1,
    "grits_top": -1,
    "grits_cont": -1,
    "merkle_unchanged_block_stability": -1,
    "nq_short_f1_at_5": -1,
    "nq_token_bounded_hit_at_5": -1,
    "full_token_recall": -1,
    "uax29_f1": -1,
    "wcxb_uax29_f1": -1,
    "uax29_precision": -1,
    "uax29_recall": -1,
    "line_break_f1": -1,
    "rouge5_f1": -1,
    "rouge_l_f1": -1,
    "autuc_byte_512_65536": -1,
    "autuc_o200k_64_4096": -1,
    "follower_survival_rate": -1,
    "survival_rate": -1,
    "hit_at_1": -1,
    "hit_at_5": -1,
    "ndcg_at_5": -1,
    "ndcg_at_10": -1,
    "mrr_at_5": -1,
    "mrr_at_10": -1,
    "recall_at_5": -1,
    "recall_at_10": -1,
    "i_html_table_cell_f1": -1,
    "achieved_rps": -1,
    "throughput_rps": -1,
    "cache_hit_rate": -1,
    # Lower-is-better (+1)
    "tokens_o200k": 1,
    "excess_boilerplate_tokens_o200k": 1,
    "boilerplate_tokens_o200k": 1,
    "websec_ipi_leak": 1,
    "websec_ipi_leak_rate": 1,
    "cost_usd_per_task": 1,
    "cost_usd_per_1k": 1,
    "cpu_us_per_kib": 1,
    "us_per_kib": 1,
    "peak_rss_bytes": 1,
    "peak_rss_kib": 1,
    "peak_heap_bytes": 1,
    "rust_heap_peak_bytes": 1,
    "c_heap_peak_bytes": 1,
    "bytes_out": 1,
    "wall_ms": 1,
    "wall_us": 1,
    "worker_cpu_us": 1,
    "scheduled_latency_us": 1,
    "service_latency_us": 1,
    "latency_ms": 1,
    "latency_us": 1,
    "duration_ms": 1,
    "duration_ns": 1,
    "duration_ns_per_op": 1,
    "cancel_propagation_ms": 1,
    "oom_events": 1,
    "error_count": 1,
    "ssrf_egress_count": 1,
    "faf_end": 1,
    "compile_time_s": 1,
    "binary_size_bytes": 1,
}

NON_NEGATIVE_METRICS: frozenset[str] = frozenset(
    {
        "tokens_o200k",
        "excess_boilerplate_tokens_o200k",
        "boilerplate_tokens_o200k",
        "websec_ipi_leak",
        "websec_ipi_leak_rate",
        "cost_usd_per_task",
        "cost_usd_per_1k",
        "cpu_us_per_kib",
        "us_per_kib",
        "peak_rss_bytes",
        "peak_rss_kib",
        "peak_heap_bytes",
        "rust_heap_peak_bytes",
        "c_heap_peak_bytes",
        "bytes_out",
        "wall_ms",
        "wall_us",
        "worker_cpu_us",
        "scheduled_latency_us",
        "service_latency_us",
        "latency_ms",
        "latency_us",
        "duration_ms",
        "duration_ns",
        "duration_ns_per_op",
        "cancel_propagation_ms",
        "oom_events",
        "error_count",
        "ssrf_egress_count",
        "faf_end",
        "compile_time_s",
        "binary_size_bytes",
        "achieved_rps",
        "throughput_rps",
        "code_zero_error_closure",
        "code_10lang",
        "math_tier1_valid",
        "math_tier2_ast_sim",
        "teds",
        "s_teds",
        "grits_top",
        "grits_cont",
        "merkle_unchanged_block_stability",
        "nq_short_f1_at_5",
        "nq_token_bounded_hit_at_5",
        "full_token_recall",
        "uax29_f1",
        "wcxb_uax29_f1",
        "uax29_precision",
        "uax29_recall",
        "line_break_f1",
        "rouge5_f1",
        "rouge_l_f1",
        "autuc_byte_512_65536",
        "autuc_o200k_64_4096",
        "follower_survival_rate",
        "survival_rate",
        "hit_at_1",
        "hit_at_5",
        "ndcg_at_5",
        "ndcg_at_10",
        "mrr_at_5",
        "mrr_at_10",
        "recall_at_5",
        "recall_at_10",
        "i_html_table_cell_f1",
        "cache_hit_rate",
    }
)


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"Duplicate JSON object key: {key!r}")
        out[key] = value
    return out


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token!r}")


def strict_json_loads(raw: str | bytes) -> Any:
    """Parse JSON strictly rejecting duplicate keys and NaN/Infinity/-Infinity."""
    return json.loads(
        raw,
        object_pairs_hook=_unique_json_object,
        parse_constant=_reject_json_constant,
    )


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def is_sha256_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def explicit_metric_orientation(metric_id: str) -> int:
    """Return `+1` (lower-is-better) or `-1` (higher-is-better), failing closed on unknowns."""
    if not isinstance(metric_id, str) or not metric_id.strip():
        raise ValueError(f"Invalid metric_id: {metric_id!r}")
    key = metric_id.strip().lower()
    if key not in METRIC_ORIENTATION:
        raise ValueError(
            f"Unregistered metric_id {metric_id!r}: explicit orientation required (fail-closed)"
        )
    return METRIC_ORIENTATION[key]


def validate_finite_metric_value(metric_id: str, value: Any) -> float:
    """Reject bool, non-numeric, NaN, Inf, and negative values on non-negative metrics."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"Metric {metric_id!r} requires finite number, got {value!r}")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"Metric {metric_id!r} has non-finite value {value!r}")
    key = metric_id.strip().lower()
    if key in NON_NEGATIVE_METRICS and fval < 0.0:
        raise ValueError(
            f"Metric {metric_id!r} cannot be negative (fail-closed leak/domain guard), got {fval}"
        )
    return fval


def validate_kaggle_plane(plane_id: Any, host_arch: Any) -> None:
    """Enforce strict Kaggle Linux x86_64 plane identity."""
    if not isinstance(plane_id, str) or not plane_id.strip():
        raise ValueError(f"Missing plane_id: {plane_id!r}")
    pid = plane_id.strip()
    lower = pid.lower()
    for prefix in FORBIDDEN_PLANE_PREFIXES:
        if lower == prefix or lower.startswith(prefix + "_") or lower.startswith(prefix + "-"):
            raise ValueError(
                f"Forbidden plane_id {pid!r} on Kaggle artifact; must be {EXPECTED_PLANE_ID!r}"
            )
    if pid != EXPECTED_PLANE_ID:
        raise ValueError(
            f"Invalid Kaggle plane_id {pid!r}; expected exactly {EXPECTED_PLANE_ID!r}"
        )
    if host_arch != EXPECTED_HOST_ARCH:
        raise ValueError(
            f"Invalid Kaggle host_arch {host_arch!r}; expected exactly {EXPECTED_HOST_ARCH!r}"
        )


def compute_bundle_id(
    *,
    sources_manifest_sha256: str,
    corpus_manifest_sha256: str,
    kernel_spec: Mapping[str, Any],
    script_sha256: str,
    protocol_version: str = OMEGA_PROTOCOL_VERSION,
) -> str:
    """Compute canonical pre-registered bundle SHA-256 identity."""
    for label, digest in (
        ("sources_manifest_sha256", sources_manifest_sha256),
        ("corpus_manifest_sha256", corpus_manifest_sha256),
        ("script_sha256", script_sha256),
    ):
        if not is_sha256_hex(digest):
            raise ValueError(f"{label} must be 64 lowercase hex chars, got {digest!r}")
    if not isinstance(kernel_spec, Mapping) or not kernel_spec:
        raise ValueError("kernel_spec must be a non-empty mapping")
    payload = {
        "protocol_version": protocol_version,
        "sources_manifest_sha256": sources_manifest_sha256,
        "corpus_manifest_sha256": corpus_manifest_sha256,
        "kernel_spec": dict(kernel_spec),
        "script_sha256": script_sha256,
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return sha256_bytes(canonical)


def validate_bundle_manifest(
    manifest: Mapping[str, Any],
    *,
    expected_script_sha256: str | None = None,
    expected_sources_manifest_sha256: str | None = None,
    expected_corpus_manifest_sha256: str | None = None,
) -> str:
    """Verify manifest protocol, plane/arch, status, and recomputed bundle_id."""
    if manifest.get("protocol") != OMEGA_PROTOCOL_VERSION:
        raise ValueError(
            f"Unexpected protocol {manifest.get('protocol')!r}; expected {OMEGA_PROTOCOL_VERSION!r}"
        )
    if manifest.get("status") != "COMPLETE":
        raise ValueError(f"Manifest status is not COMPLETE: {manifest.get('status')!r}")
    validate_kaggle_plane(manifest.get("plane_id"), manifest.get("host_arch"))

    src_sha = manifest.get("sources_manifest_sha256")
    corp_sha = manifest.get("corpus_manifest_sha256")
    scr_sha = manifest.get("script_sha256")
    kernel_spec = manifest.get("kernel_spec")
    declared_bundle = manifest.get("bundle_id")

    if expected_sources_manifest_sha256 is not None and src_sha != expected_sources_manifest_sha256:
        raise ValueError("sources_manifest_sha256 mismatch against expected digest")
    if expected_corpus_manifest_sha256 is not None and corp_sha != expected_corpus_manifest_sha256:
        raise ValueError("corpus_manifest_sha256 mismatch against expected digest")
    if expected_script_sha256 is not None and scr_sha != expected_script_sha256:
        raise ValueError("script_sha256 mismatch against expected digest")

    if not isinstance(kernel_spec, Mapping):
        raise ValueError("Manifest kernel_spec must be a mapping")
    recomputed = compute_bundle_id(
        sources_manifest_sha256=str(src_sha),
        corpus_manifest_sha256=str(corp_sha),
        kernel_spec=kernel_spec,
        script_sha256=str(scr_sha),
        protocol_version=OMEGA_PROTOCOL_VERSION,
    )
    if not is_sha256_hex(declared_bundle) or declared_bundle != recomputed:
        raise ValueError(
            f"bundle_id mismatch: declared={declared_bundle!r} recomputed={recomputed!r}"
        )

    checks = manifest.get("checks", {})
    if isinstance(checks, Mapping):
        for name, item in checks.items():
            if isinstance(item, Mapping) and item.get("status") == "FAIL":
                raise ValueError(f"Failed gate {name!r} cannot be overridden by COMPLETE")

    return recomputed


def verify_distinct_binary_hashes(
    baseline_sha256: str,
    candidate_sha256: str,
    *,
    label: str = "binary_pair",
) -> None:
    """Reject identical baseline/candidate binaries in cross-binary comparisons."""
    if not is_sha256_hex(baseline_sha256) or not is_sha256_hex(candidate_sha256):
        raise ValueError(f"{label}: binary SHA-256 digests must be 64 lowercase hex chars")
    if baseline_sha256 == candidate_sha256:
        raise ValueError(
            f"{label}: baseline and candidate binary SHA-256 are identical ({baseline_sha256})"
        )


def _norm_cpu(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(value.strip().split())


def validate_same_session(records: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
    """Require identical non-empty session_id and CPU model across all paired records."""
    if not records:
        raise ValueError("Cannot validate same-session pairing on empty records")
    sessions: set[str] = set()
    cpus: set[str] = set()
    for idx, rec in enumerate(records):
        sid = rec.get("session_id")
        cpu = _norm_cpu(rec.get("cpu_model"))
        if not isinstance(sid, str) or not sid.strip():
            raise ValueError(f"Record {idx} missing non-empty session_id")
        if not cpu:
            raise ValueError(f"Record {idx} missing non-empty cpu_model")
        sessions.add(sid.strip())
        cpus.add(cpu)
    if len(sessions) != 1:
        raise ValueError(f"Cross-session pairing rejected; session_ids={sorted(sessions)}")
    if len(cpus) != 1:
        raise ValueError(f"CPU model mismatch in paired session; cpu_models={sorted(cpus)}")
    return next(iter(sessions)), next(iter(cpus))


def validate_abba_balance(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Verify balanced interleaved ABBA/BAAB (or alternating AB/BA) round structure.

    Each record requires: `case_id`, `round_id`, `arm` (`"baseline"` or `"candidate"`),
    `block_order` (in `ABBA`, `BAAB`, `AB`, `BA`), and optional `slot` (default 0).
    """
    if not records:
        raise ValueError("Cannot validate ABBA/BAAB balance on empty records")

    seen_keys: set[tuple[str, int, str, int]] = set()
    by_case_round: dict[tuple[str, int], list[tuple[str, str, int]]] = {}

    for idx, rec in enumerate(records):
        case_id = str(rec.get("case_id", "")).strip()
        if not case_id:
            raise ValueError(f"Record {idx} missing case_id")
        round_id = rec.get("round_id")
        if isinstance(round_id, bool) or not isinstance(round_id, int) or round_id < 0:
            raise ValueError(f"Record {idx} invalid round_id: {round_id!r}")
        arm = rec.get("arm")
        if arm not in ("baseline", "candidate"):
            raise ValueError(f"Record {idx} invalid arm: {arm!r}")
        block_order = rec.get("block_order")
        if block_order not in ALLOWED_ROUND_ORDERS:
            raise ValueError(
                f"Record {idx} invalid block_order {block_order!r}; allowed={ALLOWED_ROUND_ORDERS}"
            )
        slot = rec.get("slot", 0)
        if isinstance(slot, bool) or not isinstance(slot, int) or slot < 0:
            raise ValueError(f"Record {idx} invalid slot: {slot!r}")

        dup_key = (case_id, round_id, arm, slot)
        if dup_key in seen_keys:
            raise ValueError(f"Duplicate paired observation key: {dup_key}")
        seen_keys.add(dup_key)
        by_case_round.setdefault((case_id, round_id), []).append((arm, block_order, slot))

    order_counts: dict[str, int] = {}
    cases: dict[str, list[int]] = {}
    for (case_id, round_id), items in sorted(by_case_round.items()):
        orders = {o for _, o, _ in items}
        if len(orders) != 1:
            raise ValueError(
                f"Inconsistent block_order within case={case_id!r} round={round_id}: {orders}"
            )
        order = next(iter(orders))
        n_base = sum(1 for a, _, _ in items if a == "baseline")
        n_cand = sum(1 for a, _, _ in items if a == "candidate")
        if n_base == 0 or n_cand == 0 or n_base != n_cand:
            raise ValueError(
                f"Unbalanced/missing pair in case={case_id!r} round={round_id}: "
                f"baseline={n_base}, candidate={n_cand}"
            )
        if order in ("ABBA", "BAAB") and (n_base != 2 or n_cand != 2):
            raise ValueError(
                f"Order {order} requires 2 baseline + 2 candidate slots in "
                f"case={case_id!r} round={round_id}, got {n_base}/{n_cand}"
            )
        order_counts[order] = order_counts.get(order, 0) + 1
        cases.setdefault(case_id, []).append(round_id)

    for case_id, round_ids in cases.items():
        if len(round_ids) >= 2:
            # Verify paired order alternation balances ABBA vs BAAB or AB vs BA.
            case_orders = [
                next(iter({o for _, o, _ in by_case_round[(case_id, rid)]}))
                for rid in sorted(round_ids)
            ]
            if any(o in ("AB", "BA") for o in case_orders):
                ab = case_orders.count("AB")
                ba = case_orders.count("BA")
                if abs(ab - ba) > 1:
                    raise ValueError(
                        f"Unbalanced AB/BA interleaving in case={case_id!r}: AB={ab}, BA={ba}"
                    )
            if any(o in ("ABBA", "BAAB") for o in case_orders):
                abba = case_orders.count("ABBA")
                baab = case_orders.count("BAAB")
                if abs(abba - baab) > 1:
                    raise ValueError(
                        f"Unbalanced ABBA/BAAB interleaving in case={case_id!r}: "
                        f"ABBA={abba}, BAAB={baab}"
                    )

    return {
        "n_case_rounds": len(by_case_round),
        "n_observations": len(records),
        "order_counts": dict(sorted(order_counts.items())),
        "cases": {k: len(v) for k, v in sorted(cases.items())},
    }


def validate_paired_observations(
    pairs: Sequence[Mapping[str, Any]],
    *,
    metric_id: str,
    require_same_session: bool = True,
    require_kaggle_plane: bool = True,
) -> list[dict[str, Any]]:
    """Validate pre-paired `(baseline, candidate)` observation records fail-closed.

    Each record must include: `pair_id` (or `doc_id`/`round_id`), `baseline`, `candidate`,
    and optional `cluster_id` (defaults to `pair_id`).
    """
    explicit_metric_orientation(metric_id)
    if not pairs:
        raise ValueError(f"Empty paired observations for metric {metric_id!r}")

    if require_kaggle_plane:
        for idx, rec in enumerate(pairs):
            if "plane_id" in rec or "host_arch" in rec:
                validate_kaggle_plane(rec.get("plane_id"), rec.get("host_arch"))
            else:
                raise ValueError(
                    f"Pair {idx} missing plane_id/host_arch required for Kaggle provenance"
                )

    if require_same_session:
        validate_same_session(pairs)

    seen_ids: set[str] = set()
    cleaned: list[dict[str, Any]] = []
    for idx, rec in enumerate(pairs):
        raw_id = rec.get("pair_id", rec.get("doc_id", rec.get("round_id")))
        if raw_id is None or str(raw_id).strip() == "":
            raise ValueError(f"Pair {idx} missing pair_id/doc_id/round_id")
        pid = str(raw_id).strip()
        if pid in seen_ids:
            raise ValueError(f"Duplicate pair_id {pid!r} for metric {metric_id!r}")
        seen_ids.add(pid)
        if "baseline" not in rec or "candidate" not in rec:
            raise ValueError(f"Pair {pid!r} missing baseline or candidate field")
        b_val = validate_finite_metric_value(metric_id, rec["baseline"])
        c_val = validate_finite_metric_value(metric_id, rec["candidate"])
        cluster_id = str(rec.get("cluster_id", pid)).strip() or pid
        cleaned.append(
            {
                "pair_id": pid,
                "cluster_id": cluster_id,
                "baseline": b_val,
                "candidate": c_val,
            }
        )
    return cleaned


def load_paired_jsonl(path: str | Path) -> list[dict[str, Any]]:
    """Load strict JSONL records, rejecting duplicate keys and non-finite constants."""
    rows: list[dict[str, Any]] = []
    with Path(path).open("r", encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            obj = strict_json_loads(stripped)
            if not isinstance(obj, dict):
                raise ValueError(f"Line {line_no} is not a JSON object")
            rows.append(obj)
    return rows
