"""Plane-3 GCP GCE Orchestrator for Athena-Bench v5 (Waves W1-W5).

Production-grade orchestrator enforcing verified live `athena-core-research-261017`
(`us-central1`) quotas, machine-family hardware/PMU contracts, zero-service-account
private-VPC security hygiene, sequential wave isolation, automatic C4 turbo-mode
fallback, 3-phase concurrent 2-VM VPC synchronization (W3/W4 real `h2_torture_origin`
+ `mcp_sdk/rust` SUT daemons + SUT-filtered `tc prio` Load-Gen + clean SUT stop),
optional IAP-SCP repo bundle staging, IAP-SCP artifact retrieval with strict
bidirectional SHA-256 verification and clean `pulled_dir` teardown/reset, guaranteed
zero-orphan VM deletion & failure audit receipt persistence in `finally`, GCS `rsync`
archive upload matching exact BigQuery zero-egress Parquet URIs (supporting BOTH
`sut` and `loadgen` Parquet artifacts with BigQuery `TIMESTAMP`/`JSON` logical-type
normalization) with DAK attribution labels, explicit `--budget-cap-usd` (unbounded by
default) with exact USD logging, and hardened Wave-0 idempotent provisioning.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import datetime as dt
import hashlib
import json
import logging
import math
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import time
from typing import Any, Callable, Mapping, Sequence

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Authorized GCP Project, Network, Storage & Telemetry Constants
# ---------------------------------------------------------------------------

AUTHORIZED_PROJECT_ID = "athena-core-research-261017"
AUTHORIZED_REGION = "us-central1"
DEFAULT_ZONE = "us-central1-a"
DEFAULT_C4A_ZONE = "us-central1-b"
VPC_NETWORK = "athena-research"
SUBNET_NAME = "athena-research-us"
SUBNET_CIDR = "10.72.0.0/24"
ROUTER_NAME = "athena-research-router"
NAT_NAME = "athena-research-nat"
IAP_SSH_TAG = "athena-research"
LOADGEN_TAG = "athena-loadgen"
SUT_TAG = "athena-sut"
FIREWALL_LOADGEN_TO_SUT = "athena-research-loadgen-to-sut"
FIREWALL_SUT_TO_LOADGEN = "athena-research-sut-to-loadgen"
GCS_ARCHIVE_BUCKET = "gs://athena-bench-evidence-261017"
BQ_DATASET = "athena_telemetry_v5"
BQ_LOCATION = "us-central1"

DAK_GCLOUD_METRICS_TAG = "datacloud.antigravity"
DAK_BQ_LABEL = "datacloud:antigravity"

CANONICAL_BQ_TABLES: tuple[str, ...] = (
    "runs_v5",
    "page_observations_v5",
    "macroblock_timings_v5",
    "confirmation_family_v5",
    "causal_shapley_v5",
    "rsm_surfaces_v5",
    "cart_failure_rules_v5",
    "pareto_6d_v5",
)

# Exact BigQuery column type mappings from cloud_experiments/telemetry_schema_v5.sql
BQ_TIMESTAMP_COLUMNS: Mapping[str, frozenset[str]] = {
    tbl: frozenset({"recorded_at"}) for tbl in CANONICAL_BQ_TABLES
}
BQ_JSON_COLUMNS: Mapping[str, frozenset[str]] = {
    "runs_v5": frozenset({"config_json"}),
    "page_observations_v5": frozenset(),
    "macroblock_timings_v5": frozenset(),
    "confirmation_family_v5": frozenset(),
    "causal_shapley_v5": frozenset({"interaction_json"}),
    "rsm_surfaces_v5": frozenset(
        {"factor_names_json", "linear_json", "quadratic_json", "stationary_point_json"}
    ),
    "cart_failure_rules_v5": frozenset(),
    "pareto_6d_v5": frozenset(),
}
BQ_BOOL_COLUMNS: Mapping[str, frozenset[str]] = {
    "runs_v5": frozenset(),
    "page_observations_v5": frozenset(),
    "macroblock_timings_v5": frozenset({"is_warmup"}),
    "confirmation_family_v5": frozenset(),
    "causal_shapley_v5": frozenset(),
    "rsm_surfaces_v5": frozenset(),
    "cart_failure_rules_v5": frozenset(),
    "pareto_6d_v5": frozenset({"feasible", "is_pareto_optimal"}),
}

BQ_LABEL_SUPPORTED_SUBCOMMANDS: frozenset[str] = frozenset(
    {"mk", "load", "query", "update", "cp", "extract"}
)
BQ_LABEL_FORBIDDEN_SUBCOMMANDS: frozenset[str] = frozenset(
    {"ls", "show", "rm", "head", "version", "cancel"}
)

MACHINE_CATALOG: Mapping[str, Mapping[str, Any]] = {
    "c4-standard-24-lssd": {
        "family": "c4",
        "arch": "x86_64",
        "vcpus": 24,
        "ram_gb": 90,
        "has_builtin_lssd": True,
        "local_ssd_gb": 1500,
        "hourly_usd_est": 1.3260,
    },
    "c4-standard-16-lssd": {
        "family": "c4",
        "arch": "x86_64",
        "vcpus": 16,
        "ram_gb": 60,
        "has_builtin_lssd": True,
        "local_ssd_gb": 750,
        "hourly_usd_est": 0.8580,
    },
    "c4a-standard-16-lssd": {
        "family": "c4a",
        "arch": "arm64",
        "vcpus": 16,
        "ram_gb": 64,
        "has_builtin_lssd": True,
        "local_ssd_gb": 1500,
        "hourly_usd_est": 0.7820,
    },
    "n4-standard-16": {
        "family": "n4",
        "arch": "x86_64",
        "vcpus": 16,
        "ram_gb": 64,
        "has_builtin_lssd": False,
        "local_ssd_gb": 0,
        "hourly_usd_est": 0.7616,
    },
}

HDB_USD_PER_GB_HOUR_EST = 0.08 / 730.0
CLOUD_NAT_USD_PER_HOUR_EST = 0.044

MIN_MAX_RUN_DURATION_S = 120
MAX_MAX_RUN_DURATION_S = 7 * 86400
EXEC_TIMEOUT_SAFETY_MARGIN_S = 1200  # Strict 20m margin before GCE VM termination
SOAK_MATRIX_CELLS = 9  # 3 allocators x 3 cgroup memory limits

# Real non-placeholder URL required by athena_cloudbench (forbids *.invalid / example.*)
REAL_BENCH_URL = "https://en.wikipedia.org/wiki/HTML"

_RFC1035_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DURATION_RE = re.compile(r"^(?:(?P<d>\d+)d)?(?:(?P<h>\d+)h)?(?:(?P<m>\d+)m)?(?:(?P<s>\d+)s)?$")
_RUN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")
_BQ_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_TURBO_REJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"turbo[_-]?mode", re.IGNORECASE),
    re.compile(r"ALL_CORE_MAX", re.IGNORECASE),
    re.compile(r"advancedMachineFeatures\.turboMode", re.IGNORECASE),
)

_NOT_FOUND_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bnot\s+found\b", re.IGNORECASE),
    re.compile(r"\b404\b"),
    re.compile(r"matched\s+no\s+objects", re.IGNORECASE),
    re.compile(r"does\s+not\s+exist", re.IGNORECASE),
    re.compile(r"no\s+urls\s+matched", re.IGNORECASE),
)


class OrchestratorError(RuntimeError):
    """Base error for Plane-3 GCP orchestration failures."""


class QuotaViolationError(OrchestratorError):
    """Raised when a wave or VM spec exceeds verified GCP project quotas."""


class SpecValidationError(OrchestratorError):
    """Raised when a VM or wave spec violates hardware/security invariants."""


class ManifestVerificationError(OrchestratorError):
    """Raised when retrieved artifacts fail SHA-256 or path-safety verification."""


class BudgetExceededError(OrchestratorError):
    """Raised when projected or actual USD spend exceeds an explicit --budget-cap-usd."""


class CommandExecutionError(OrchestratorError):
    """Raised when an external gcloud/bq subprocess returns a non-zero exit code."""

    def __init__(self, cmd: Sequence[str], returncode: int, stdout: str, stderr: str) -> None:
        self.cmd = tuple(cmd)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        super().__init__(
            f"Command failed (rc={returncode}): {' '.join(cmd)}\nSTDERR: {stderr.strip()}"
        )


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


CommandRunner = Callable[[Sequence[str], Mapping[str, str], float | None], CommandResult]


@dataclass(frozen=True)
class QuotaLimits:
    """Verified live quotas for athena-core-research-261017 (us-central1)."""

    cpus_all_regions: int = 32
    c4_cpus: int = 24
    c4a_cpus: int = 24
    n4_cpus: int = 200
    hdb_gb: int = 500
    local_ssd_gb: int = 6000
    preemptible_cpus: int = 0


VERIFIED_QUOTAS = QuotaLimits()


@dataclass(frozen=True)
class VmSpec:
    """Validated GCE VM specification with strict family and security invariants."""

    name: str
    role: str
    machine_type: str
    zone: str = DEFAULT_ZONE
    boot_disk_gb: int = 120
    boot_disk_type: str = "hyperdisk-balanced"
    image_project: str = "debian-cloud"
    image_family: str = "debian-13"
    performance_monitoring_unit: str | None = None
    threads_per_core: int | None = None
    turbo_mode: str | None = None
    max_run_duration: str = "3h"
    instance_termination_action: str = "DELETE"
    provisioning_model: str = "STANDARD"
    no_service_account: bool = True
    no_scopes: bool = True
    no_address: bool = True
    network: str = VPC_NETWORK
    subnet: str = SUBNET_NAME
    tags: tuple[str, ...] = (IAP_SSH_TAG, SUT_TAG)
    labels: tuple[tuple[str, str], ...] = ()
    explicit_local_ssd_count: int = 0

    @property
    def catalog_entry(self) -> Mapping[str, Any]:
        if self.machine_type not in MACHINE_CATALOG:
            raise SpecValidationError(f"Unsupported Plane-3 machine_type: {self.machine_type!r}")
        return MACHINE_CATALOG[self.machine_type]

    @property
    def family(self) -> str:
        return str(self.catalog_entry["family"])

    @property
    def arch(self) -> str:
        return str(self.catalog_entry["arch"])

    @property
    def vcpus(self) -> int:
        return int(self.catalog_entry["vcpus"])

    @property
    def local_ssd_gb(self) -> int:
        return int(self.catalog_entry["local_ssd_gb"])

    @property
    def hourly_usd_est(self) -> float:
        return float(self.catalog_entry["hourly_usd_est"]) + (
            self.boot_disk_gb * HDB_USD_PER_GB_HOUR_EST
        )


@dataclass(frozen=True)
class WavePlan:
    """Complete sequential Plane-3 wave specification."""

    wave_id: str
    title: str
    description: str
    vms: tuple[VmSpec, ...]
    workloads: tuple[str, ...]
    estimated_hours: float
    remote_scripts: Mapping[str, str]
    expected_parquet_tables: tuple[str, ...] = ("runs_v5", "macroblock_timings_v5")
    requires_two_vm_vpc: bool = False
    soak_timeout_s: int = 0
    cdm_formula_count: int = 0


@dataclass
class WaveReceipt:
    """Structured audit receipt emitted after running (or dry-running) a wave."""

    run_id: str
    wave_id: str
    status: str
    started_at_utc: str
    finished_at_utc: str
    elapsed_s: float
    vms_requested: list[str]
    vms_deleted: list[str]
    orphan_vms_after_cleanup: list[str]
    turbo_mode_fallback_used: dict[str, bool] = field(default_factory=dict)
    verified_artifacts: dict[str, str] = field(default_factory=dict)
    gcs_uri: str | None = None
    bq_loaded_tables: list[str] = field(default_factory=list)
    bq_loaded_uris: list[str] = field(default_factory=list)
    missing_parquet_tables: list[str] = field(default_factory=list)
    estimated_cost_usd: float = 0.0
    actual_runtime_cost_usd_est: float = 0.0
    commands_recorded: list[list[str]] = field(default_factory=list)
    error: str | None = None


def build_gcloud_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return subprocess env with DAK attribution appended to CLOUDSDK_METRICS_ENVIRONMENT."""
    env = dict(os.environ if base_env is None else base_env)
    existing = env.get("CLOUDSDK_METRICS_ENVIRONMENT", "").strip()
    tokens = existing.split() if existing else []
    if DAK_GCLOUD_METRICS_TAG not in tokens:
        tokens.append(DAK_GCLOUD_METRICS_TAG)
    env["CLOUDSDK_METRICS_ENVIRONMENT"] = " ".join(tokens)
    return env


def build_bq_command(
    subcommand: str,
    args: Sequence[str],
    *,
    project_id: str = AUTHORIZED_PROJECT_ID,
    extra_labels: Sequence[str] = (),
    global_flags: Sequence[str] = (),
) -> list[str]:
    """Construct a `bq` CLI invocation with strict DAK `--label` and global-flag placement."""
    _validate_project_id(project_id)
    sub = subcommand.strip().lower()
    if sub not in BQ_LABEL_SUPPORTED_SUBCOMMANDS and sub not in BQ_LABEL_FORBIDDEN_SUBCOMMANDS:
        raise SpecValidationError(f"Unknown or unvalidated bq subcommand: {subcommand!r}")

    has_user_label = any(
        a == "--label" or a.startswith("--label=") for a in (*args, *global_flags)
    ) or bool(extra_labels)
    prefix = ["bq", f"--project_id={project_id}", *global_flags, sub]
    if sub in BQ_LABEL_FORBIDDEN_SUBCOMMANDS:
        if has_user_label:
            raise SpecValidationError(
                f"bq subcommand {sub!r} does NOT accept --label flags; refusing invalid invocation."
            )
        return [*prefix, *args]

    cmd = list(prefix)
    labels_to_add: list[str] = []
    if not any(a == DAK_BQ_LABEL or a == f"--label={DAK_BQ_LABEL}" for a in args):
        labels_to_add.append(DAK_BQ_LABEL)
    for lbl in extra_labels:
        if lbl != DAK_BQ_LABEL:
            labels_to_add.append(lbl)
    for lbl in labels_to_add:
        cmd.extend(["--label", lbl])
    cmd.extend(args)
    return cmd


def default_command_runner(
    cmd: Sequence[str],
    env: Mapping[str, str],
    timeout_s: float | None = None,
) -> CommandResult:
    """Execute a subprocess safely with shell=False."""
    completed = subprocess.run(
        list(cmd),
        env=dict(env),
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    return CommandResult(
        returncode=completed.returncode,
        stdout=completed.stdout,
        stderr=completed.stderr,
    )


def _validate_project_id(project_id: str) -> None:
    if project_id != AUTHORIZED_PROJECT_ID:
        raise SpecValidationError(
            f"Refusing unauthorized GCP project {project_id!r}; expected {AUTHORIZED_PROJECT_ID!r}."
        )


def _validate_budget_cap(budget_cap_usd: float | None) -> float | None:
    if budget_cap_usd is None:
        return None
    cap = float(budget_cap_usd)
    if not math.isfinite(cap) or cap <= 0.0:
        raise SpecValidationError(
            f"--budget-cap-usd must be a finite positive number (or None for unbounded), got {budget_cap_usd!r}."
        )
    return round(cap, 6)


def parse_gce_duration_seconds(duration: str) -> int:
    """Parse a GCE duration string (e.g. '3h', '30m', '1d2h') into seconds."""
    if not duration:
        raise SpecValidationError("Empty GCE duration string.")
    match = _DURATION_RE.match(duration)
    if not match or not any(match.group(k) for k in ("d", "h", "m", "s")):
        raise SpecValidationError(f"Invalid GCE duration string: {duration!r}")
    return (
        int(match.group("d") or 0) * 86400
        + int(match.group("h") or 0) * 3600
        + int(match.group("m") or 0) * 60
        + int(match.group("s") or 0)
    )


def compute_safe_exec_timeout_s(
    wave: WavePlan,
    *,
    safety_margin_s: int = EXEC_TIMEOUT_SAFETY_MARGIN_S,
) -> float:
    """Compute SSH execution timeout strictly < min(max_run_duration) - 20m.

    Guarantees at least `safety_margin_s` (default 1200s = 20 minutes) remains before
    GCE auto-deletes the VM so IAP-SCP artifact pull and clean teardown can finish.
    """
    if not wave.vms:
        raise SpecValidationError(f"Wave {wave.wave_id} has zero VMs.")
    min_vm_dur_s = min(parse_gce_duration_seconds(vm.max_run_duration) for vm in wave.vms)
    hard_limit_s = min_vm_dur_s - int(safety_margin_s)
    if hard_limit_s <= 60:
        raise SpecValidationError(
            f"Wave {wave.wave_id} min max_run_duration ({min_vm_dur_s}s) does not leave "
            f"a safe {safety_margin_s}s margin before GCE termination."
        )
    if wave.soak_timeout_s < 0:
        raise SpecValidationError(
            f"Wave {wave.wave_id} soak_timeout_s must be non-negative, got {wave.soak_timeout_s}."
        )
    if wave.soak_timeout_s >= hard_limit_s:
        raise SpecValidationError(
            f"Wave {wave.wave_id} total soak_timeout_s ({wave.soak_timeout_s}s) MUST be strictly "
            f"less than max_run_duration - {safety_margin_s}s ({hard_limit_s}s)."
        )
    if wave.soak_timeout_s > 0:
        desired = float(wave.soak_timeout_s) + 1800.0
    else:
        desired = max(3600.0, float(wave.estimated_hours) * 3600.0)
    safe_cap = float(hard_limit_s - 60)
    return min(desired, safe_cap)


def compute_per_cell_soak_timeout_s(total_soak_timeout_s: int, cells: int = SOAK_MATRIX_CELLS) -> int:
    """Divide total soak timeout budget cleanly across all allocator x cgroup cells."""
    if total_soak_timeout_s <= 0:
        raise SpecValidationError(f"soak_timeout_s must be positive, got {total_soak_timeout_s}")
    if cells <= 0:
        raise SpecValidationError(f"cells must be positive, got {cells}")
    return max(1, total_soak_timeout_s // cells)

def validate_vm_spec(spec: VmSpec) -> None:
    """Strictly validate hardware family rules, disk type, and security hygiene."""
    if not _RFC1035_RE.match(spec.name):
        raise SpecValidationError(f"Invalid GCE instance name (RFC 1035): {spec.name!r}")
    if spec.role not in {"sut", "loadgen", "cdm"}:
        raise SpecValidationError(f"Invalid VM role: {spec.role!r}")

    entry = spec.catalog_entry
    family = str(entry["family"])
    has_builtin_lssd = bool(entry["has_builtin_lssd"])

    if not spec.no_service_account or not spec.no_scopes:
        raise SpecValidationError(
            f"VM {spec.name} MUST enforce --no-service-account AND --no-scopes."
        )
    if not spec.no_address:
        raise SpecValidationError(
            f"VM {spec.name} MUST enforce --no-address (private VPC + Cloud NAT + IAP only)."
        )
    if spec.provisioning_model != "STANDARD":
        raise SpecValidationError(
            f"VM {spec.name} MUST use STANDARD on-demand provisioning (PREEMPTIBLE_CPUS=0)."
        )
    if spec.instance_termination_action != "DELETE":
        raise SpecValidationError(
            f"VM {spec.name} MUST set --instance-termination-action=DELETE."
        )
    dur_s = parse_gce_duration_seconds(spec.max_run_duration)
    if dur_s < MIN_MAX_RUN_DURATION_S or dur_s > MAX_MAX_RUN_DURATION_S:
        raise SpecValidationError(
            f"VM {spec.name} --max-run-duration={spec.max_run_duration!r} ({dur_s}s) "
            f"outside safe GCE bounds [{MIN_MAX_RUN_DURATION_S}s, {MAX_MAX_RUN_DURATION_S}s]."
        )
    if spec.boot_disk_type != "hyperdisk-balanced":
        raise SpecValidationError(
            f"VM {spec.name} MUST use --boot-disk-type=hyperdisk-balanced, got {spec.boot_disk_type!r}."
        )
    if spec.boot_disk_gb < 20 or spec.boot_disk_gb > VERIFIED_QUOTAS.hdb_gb:
        raise SpecValidationError(
            f"VM {spec.name} boot_disk_gb={spec.boot_disk_gb} out of allowed [20, {VERIFIED_QUOTAS.hdb_gb}]."
        )
    if spec.network != VPC_NETWORK or spec.subnet != SUBNET_NAME:
        raise SpecValidationError(
            f"VM {spec.name} MUST attach to {VPC_NETWORK}/{SUBNET_NAME}, got {spec.network}/{spec.subnet}."
        )
    if IAP_SSH_TAG not in spec.tags:
        raise SpecValidationError(
            f"VM {spec.name} MUST include tag {IAP_SSH_TAG!r} for IAP SSH/SCP reachability."
        )
    if has_builtin_lssd and spec.explicit_local_ssd_count != 0:
        raise SpecValidationError(
            f"VM {spec.name} ({spec.machine_type}) uses built-in -lssd and MUST NEVER pass --local-ssd."
        )
    if spec.explicit_local_ssd_count != 0:
        raise SpecValidationError(
            f"VM {spec.name} MUST NEVER pass explicit --local-ssd flag."
        )

    if family == "c4":
        if spec.image_family != "debian-13":
            raise SpecValidationError(f"C4 VM {spec.name} requires --image-family=debian-13.")
        if spec.performance_monitoring_unit != "standard":
            raise SpecValidationError(
                f"C4 VM {spec.name} requires --performance-monitoring-unit=standard."
            )
        if spec.threads_per_core != 1:
            raise SpecValidationError(f"C4 VM {spec.name} requires --threads-per-core=1.")
        if spec.turbo_mode not in (None, "ALL_CORE_MAX"):
            raise SpecValidationError(
                f"C4 VM {spec.name} only supports turbo_mode='ALL_CORE_MAX' or None, got {spec.turbo_mode!r}."
            )
    elif family == "c4a":
        if spec.image_family != "debian-13-arm64":
            raise SpecValidationError(
                f"C4A ARM64 VM {spec.name} requires --image-family=debian-13-arm64."
            )
        if spec.performance_monitoring_unit != "standard":
            raise SpecValidationError(
                f"C4A VM {spec.name} requires --performance-monitoring-unit=standard."
            )
        if spec.threads_per_core is not None:
            raise SpecValidationError(
                f"C4A ARM64 VM {spec.name} MUST OMIT --threads-per-core (got {spec.threads_per_core!r})."
            )
        if spec.turbo_mode is not None:
            raise SpecValidationError(
                f"C4A ARM64 VM {spec.name} MUST OMIT --turbo-mode (got {spec.turbo_mode!r})."
            )
    elif family == "n4":
        if spec.image_family != "debian-13":
            raise SpecValidationError(f"N4 VM {spec.name} requires --image-family=debian-13.")
        if spec.turbo_mode is not None:
            raise SpecValidationError(f"N4 VM {spec.name} MUST OMIT --turbo-mode.")
    else:
        raise SpecValidationError(f"Unhandled machine family {family!r}")


def validate_wave_quotas(wave: WavePlan, quotas: QuotaLimits = VERIFIED_QUOTAS) -> dict[str, int]:
    """Validate every VM in a wave, timeout safety margin, and peak concurrent quotas."""
    if not wave.vms:
        raise SpecValidationError(f"Wave {wave.wave_id} has zero VMs.")

    seen_names: set[str] = set()
    total_vcpus = 0
    c4_vcpus = 0
    c4a_vcpus = 0
    n4_vcpus = 0
    total_hdb_gb = 0
    total_lssd_gb = 0

    for vm in wave.vms:
        validate_vm_spec(vm)
        if vm.name in seen_names:
            raise SpecValidationError(f"Duplicate VM name {vm.name!r} in wave {wave.wave_id}.")
        seen_names.add(vm.name)
        total_vcpus += vm.vcpus
        if vm.family == "c4":
            c4_vcpus += vm.vcpus
        elif vm.family == "c4a":
            c4a_vcpus += vm.vcpus
        elif vm.family == "n4":
            n4_vcpus += vm.vcpus
        total_hdb_gb += vm.boot_disk_gb
        total_lssd_gb += vm.local_ssd_gb

    if wave.requires_two_vm_vpc:
        roles = {vm.role for vm in wave.vms}
        if roles != {"loadgen", "sut"}:
            raise SpecValidationError(
                f"2-VM VPC wave {wave.wave_id} requires roles {{'loadgen', 'sut'}}, got {roles}."
            )
        loadgen_vm = next(vm for vm in wave.vms if vm.role == "loadgen")
        sut_vm = next(vm for vm in wave.vms if vm.role == "sut")
        if LOADGEN_TAG not in loadgen_vm.tags or SUT_TAG not in sut_vm.tags:
            raise SpecValidationError(
                f"2-VM VPC wave {wave.wave_id} requires {LOADGEN_TAG!r} on loadgen and {SUT_TAG!r} on SUT."
            )

    # Validate timeout safety margin (< max_run_duration - 20m)
    compute_safe_exec_timeout_s(wave)

    violations: list[str] = []
    if total_vcpus > quotas.cpus_all_regions:
        violations.append(f"CPUS_ALL_REGIONS {total_vcpus} > {quotas.cpus_all_regions}")
    if c4_vcpus > quotas.c4_cpus:
        violations.append(f"C4_CPUS {c4_vcpus} > {quotas.c4_cpus}")
    if c4a_vcpus > quotas.c4a_cpus:
        violations.append(f"C4A_CPUS {c4a_vcpus} > {quotas.c4a_cpus}")
    if n4_vcpus > quotas.n4_cpus:
        violations.append(f"N4_CPUS {n4_vcpus} > {quotas.n4_cpus}")
    if total_hdb_gb > quotas.hdb_gb:
        violations.append(f"HDB_GB {total_hdb_gb} > {quotas.hdb_gb}")
    if total_lssd_gb > quotas.local_ssd_gb:
        violations.append(f"LOCAL_SSD_GB {total_lssd_gb} > {quotas.local_ssd_gb}")
    if violations:
        raise QuotaViolationError(
            f"Wave {wave.wave_id} violates live quotas: {'; '.join(violations)}"
        )

    return {
        "total_vcpus": total_vcpus,
        "c4_vcpus": c4_vcpus,
        "c4a_vcpus": c4a_vcpus,
        "n4_vcpus": n4_vcpus,
        "total_hdb_gb": total_hdb_gb,
        "total_lssd_gb": total_lssd_gb,
    }


def estimate_wave_cost_usd(wave: WavePlan, hours_override: float | None = None) -> float:
    """Compute transparent estimated on-demand USD cost for a wave (VMs + HDB + NAT)."""
    hours = wave.estimated_hours if hours_override is None else max(0.0, hours_override)
    vm_hourly = sum(vm.hourly_usd_est for vm in wave.vms)
    return round((vm_hourly + CLOUD_NAT_USD_PER_HOUR_EST) * hours, 4)


# ---------------------------------------------------------------------------
# BigQuery Parquet TIMESTAMP/JSON Compatibility Normalization & Validation
# ---------------------------------------------------------------------------


def _parse_bool_for_bigquery(value: Any, col_label: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value in (0, 1):
            return bool(value)
        raise SpecValidationError(f"Invalid integer boolean {value!r} for BigQuery BOOL column {col_label}")
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "t", "yes"):
            return True
        if low in ("false", "0", "f", "no"):
            return False
        raise SpecValidationError(f"Invalid string boolean {value!r} for BigQuery BOOL column {col_label}")
    raise SpecValidationError(
        f"Unsupported value {value!r} (type {type(value).__name__}) for BigQuery BOOL column {col_label}"
    )


def _parse_iso_timestamp_utc(value: Any) -> dt.datetime | None:
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        return value.astimezone(dt.timezone.utc) if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
    if not isinstance(value, str):
        raise SpecValidationError(f"Invalid timestamp value type: {type(value).__name__}")
    raw = value.strip()
    if not raw:
        raise SpecValidationError("Empty timestamp string for BigQuery TIMESTAMP column.")
    if raw.endswith("Z") or raw.endswith("z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(raw)
    except ValueError as exc:
        raise SpecValidationError(f"Invalid ISO-8601 timestamp for BigQuery: {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def normalize_parquet_for_bigquery(
    parquet_path: Path,
    table_name: str,
    *,
    out_path: Path | None = None,
) -> dict[str, Any]:
    """Normalize Parquet column types for BigQuery `TIMESTAMP` (UTC MICROS), `JSON`, and `BOOL`.

    - Converts ISO-8601 string or naive/non-microsecond `recorded_at` -> `pa.timestamp("us", tz="UTC")`.
    - Validates JSON syntax in every `*_json` column and converts -> `pa.json_()` (Parquet `LogicalType::JSON`).
    - Converts integer 0/1 boolean columns (`is_warmup`, `feasible`, `is_pareto_optimal`) -> `pa.bool_()`.
    """
    if table_name not in CANONICAL_BQ_TABLES:
        raise SpecValidationError(f"Non-canonical BigQuery table name: {table_name!r}")
    try:
        import pyarrow as pa
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise OrchestratorError("pyarrow is required for BigQuery Parquet normalization.") from exc

    src = Path(parquet_path)
    dst = src if out_path is None else Path(out_path)
    try:
        table = pq.read_table(src)
    except Exception as exc:
        raise ManifestVerificationError(f"Corrupt or unreadable Parquet file {src}: {exc}") from exc

    ts_cols = BQ_TIMESTAMP_COLUMNS.get(table_name, frozenset())
    json_cols = BQ_JSON_COLUMNS.get(table_name, frozenset())
    bool_cols = BQ_BOOL_COLUMNS.get(table_name, frozenset())

    has_pa_json = hasattr(pa, "json_")
    new_fields: list[Any] = []
    new_arrays: list[Any] = []
    converted_ts: list[str] = []
    converted_json: list[str] = []
    converted_bool: list[str] = []

    for idx, field_obj in enumerate(table.schema):
        cname = field_obj.name
        col = table.column(idx)
        nullable = field_obj.nullable
        if cname in ts_cols:
            target_type = pa.timestamp("us", tz="UTC")
            if col.null_count > 0:
                raise SpecValidationError(
                    f"NULL value refused in BigQuery NOT NULL TIMESTAMP column {table_name}.{cname}"
                )
            if pa.types.is_timestamp(field_obj.type):
                if field_obj.type != target_type:
                    raw_vals = [_parse_iso_timestamp_utc(v) for v in col.to_pylist()]
                    arr = pa.array(raw_vals, type=target_type)
                    converted_ts.append(cname)
                else:
                    arr = col.combine_chunks()
            elif pa.types.is_string(field_obj.type) or pa.types.is_large_string(field_obj.type):
                raw_vals = [_parse_iso_timestamp_utc(v) for v in col.to_pylist()]
                arr = pa.array(raw_vals, type=target_type)
                converted_ts.append(cname)
            else:
                raise SpecValidationError(
                    f"Unsupported type {field_obj.type} for BigQuery TIMESTAMP column {table_name}.{cname}"
                )
            new_fields.append(pa.field(cname, target_type, nullable=False))
            new_arrays.append(arr)
        elif cname in json_cols:
            py_vals = col.to_pylist()
            validated_strs: list[str] = []
            for v in py_vals:
                if v is None:
                    raise SpecValidationError(
                        f"NULL value refused in BigQuery NOT NULL JSON column {table_name}.{cname}"
                    )
                if isinstance(v, str):
                    try:
                        json.loads(v)
                    except json.JSONDecodeError as exc:
                        raise SpecValidationError(
                            f"Invalid JSON payload in {table_name}.{cname}: {exc}"
                        ) from exc
                    validated_strs.append(v)
                else:
                    raise SpecValidationError(
                        f"Unsupported JSON cell type {type(v).__name__} in {table_name}.{cname}"
                    )
            if has_pa_json:
                json_type = pa.json_()
                if field_obj.type != json_type:
                    converted_json.append(cname)
                arr = pa.array(validated_strs, type=json_type)
                new_fields.append(pa.field(cname, json_type, nullable=False))
            else:
                arr = pa.array(validated_strs, type=pa.string())
                new_fields.append(pa.field(cname, pa.string(), nullable=False))
            new_arrays.append(arr)
        elif cname in bool_cols:
            if col.null_count > 0:
                raise SpecValidationError(
                    f"NULL value refused in BigQuery NOT NULL BOOL column {table_name}.{cname}"
                )
            if pa.types.is_boolean(field_obj.type):
                arr = col.combine_chunks()
            else:
                py_vals = [_parse_bool_for_bigquery(v, f"{table_name}.{cname}") for v in col.to_pylist()]
                arr = pa.array(py_vals, type=pa.bool_())
                converted_bool.append(cname)
            new_fields.append(pa.field(cname, pa.bool_(), nullable=False))
            new_arrays.append(arr)
        else:
            new_fields.append(field_obj)
            new_arrays.append(col.combine_chunks())

    out_table = pa.Table.from_arrays(new_arrays, schema=pa.schema(new_fields))
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp_dst = dst.parent / f".{dst.name}.bqtmp.{os.getpid()}"
    pq.write_table(out_table, tmp_dst, compression="zstd")
    os.replace(tmp_dst, dst)
    return {
        "table_name": table_name,
        "row_count": out_table.num_rows,
        "converted_timestamp_cols": converted_ts,
        "converted_json_cols": converted_json,
        "converted_bool_cols": converted_bool,
        "native_parquet_json": has_pa_json,
        "output_path": str(dst),
    }


def validate_parquet_bq_compatibility(parquet_path: Path, table_name: str) -> tuple[bool, list[str]]:
    """Inspect a Parquet file's physical/logical schema for BigQuery TIMESTAMP/JSON/BOOL readiness."""
    if table_name not in CANONICAL_BQ_TABLES:
        raise SpecValidationError(f"Non-canonical BigQuery table name: {table_name!r}")
    try:
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise OrchestratorError("pyarrow is required for Parquet schema validation.") from exc

    try:
        pf = pq.ParquetFile(parquet_path)
    except Exception as exc:
        raise ManifestVerificationError(f"Corrupt or unreadable Parquet file {parquet_path}: {exc}") from exc

    p_schema = pf.schema
    col_map = {p_schema.column(i).name: p_schema.column(i) for i in range(len(p_schema))}
    issues: list[str] = []

    for col in BQ_TIMESTAMP_COLUMNS.get(table_name, frozenset()):
        if col not in col_map:
            continue
        c = col_map[col]
        ltype = str(c.logical_type)
        if "Timestamp(isAdjustedToUTC=true" not in ltype or "microseconds" not in ltype:
            issues.append(f"{col}: expected UTC TIMESTAMP_MICROS, got {c.physical_type}/{ltype}")

    for col in BQ_JSON_COLUMNS.get(table_name, frozenset()):
        if col not in col_map:
            continue
        c = col_map[col]
        if str(c.logical_type) != "JSON" and str(c.converted_type) != "JSON":
            issues.append(f"{col}: expected Parquet LogicalType::JSON, got {c.physical_type}/{c.logical_type}")

    for col in BQ_BOOL_COLUMNS.get(table_name, frozenset()):
        if col not in col_map:
            continue
        c = col_map[col]
        if str(c.physical_type) != "BOOLEAN":
            issues.append(f"{col}: expected BOOLEAN, got {c.physical_type}")

    return len(issues) == 0, issues


# ---------------------------------------------------------------------------
# Command Builders (Syntax Verified Against Live gcloud & bq Help)
# ---------------------------------------------------------------------------


def build_wave0_commands(
    *,
    project_id: str = AUTHORIZED_PROJECT_ID,
    region: str = AUTHORIZED_REGION,
) -> dict[str, list[str]]:
    """Build Wave-0 network, GCS, and BigQuery provisioning commands."""
    _validate_project_id(project_id)
    return {
        "create_router": [
            "gcloud",
            "compute",
            "routers",
            "create",
            ROUTER_NAME,
            f"--network={VPC_NETWORK}",
            f"--region={region}",
            f"--project={project_id}",
            "--quiet",
        ],
        "create_nat": [
            "gcloud",
            "compute",
            "routers",
            "nats",
            "create",
            NAT_NAME,
            f"--router={ROUTER_NAME}",
            f"--region={region}",
            "--auto-allocate-nat-external-ips",
            f"--nat-custom-subnet-ip-ranges={SUBNET_NAME}",
            f"--project={project_id}",
            "--quiet",
        ],
        "create_fw_loadgen_to_sut": [
            "gcloud",
            "compute",
            "firewall-rules",
            "create",
            FIREWALL_LOADGEN_TO_SUT,
            f"--network={VPC_NETWORK}",
            "--direction=INGRESS",
            "--priority=1000",
            "--allow=tcp,udp,icmp",
            f"--source-tags={LOADGEN_TAG}",
            f"--target-tags={SUT_TAG}",
            "--description=East-west Plane-3 loadgen to SUT traffic (tag-only)",
            f"--project={project_id}",
            "--quiet",
        ],
        "create_fw_sut_to_loadgen": [
            "gcloud",
            "compute",
            "firewall-rules",
            "create",
            FIREWALL_SUT_TO_LOADGEN,
            f"--network={VPC_NETWORK}",
            "--direction=INGRESS",
            "--priority=1000",
            "--allow=tcp,udp,icmp",
            f"--source-tags={SUT_TAG}",
            f"--target-tags={LOADGEN_TAG}",
            "--description=East-west Plane-3 SUT to loadgen traffic (tag-only)",
            f"--project={project_id}",
            "--quiet",
        ],
        "create_gcs_bucket": [
            "gcloud",
            "storage",
            "buckets",
            "create",
            GCS_ARCHIVE_BUCKET,
            f"--location={region}",
            "--uniform-bucket-level-access",
            "--public-access-prevention",
            f"--project={project_id}",
            "--quiet",
        ],
        "create_bq_dataset": build_bq_command(
            "mk",
            [
                "--dataset",
                f"--data_location={BQ_LOCATION}",
                "--description=Athena-Bench v5 telemetry dataset (us-central1)",
                f"{project_id}:{BQ_DATASET}",
            ],
            project_id=project_id,
        ),
    }


def build_vm_create_command(
    spec: VmSpec,
    *,
    project_id: str = AUTHORIZED_PROJECT_ID,
    omit_turbo_mode: bool = False,
) -> list[str]:
    """Build verified `gcloud compute instances create` argv for a Plane-3 VM."""
    _validate_project_id(project_id)
    validate_vm_spec(spec)

    cmd = [
        "gcloud",
        "compute",
        "instances",
        "create",
        spec.name,
        f"--project={project_id}",
        f"--zone={spec.zone}",
        f"--machine-type={spec.machine_type}",
        f"--provisioning-model={spec.provisioning_model}",
        f"--image-project={spec.image_project}",
        f"--image-family={spec.image_family}",
        f"--boot-disk-type={spec.boot_disk_type}",
        f"--boot-disk-size={spec.boot_disk_gb}GB",
        f"--network={spec.network}",
        f"--subnet={spec.subnet}",
        "--no-address",
        "--no-service-account",
        "--no-scopes",
        f"--max-run-duration={spec.max_run_duration}",
        f"--instance-termination-action={spec.instance_termination_action}",
        "--no-restart-on-failure",
        f"--tags={','.join(spec.tags)}",
    ]

    if spec.performance_monitoring_unit is not None:
        cmd.append(f"--performance-monitoring-unit={spec.performance_monitoring_unit}")
    if spec.threads_per_core is not None:
        cmd.append(f"--threads-per-core={spec.threads_per_core}")
    if spec.turbo_mode is not None and not omit_turbo_mode:
        cmd.append(f"--turbo-mode={spec.turbo_mode}")

    if spec.labels:
        label_str = ",".join(f"{k}={v}" for k, v in spec.labels)
        cmd.append(f"--labels={label_str}")

    cmd.append("--quiet")
    return cmd


def build_vm_delete_command(
    vm_names: Sequence[str],
    *,
    zone: str = DEFAULT_ZONE,
    project_id: str = AUTHORIZED_PROJECT_ID,
) -> list[str]:
    """Build verified `gcloud compute instances delete` argv deleting all disks."""
    _validate_project_id(project_id)
    if not vm_names:
        raise SpecValidationError("vm_names must be non-empty.")
    for name in vm_names:
        if not _RFC1035_RE.match(name):
            raise SpecValidationError(f"Invalid instance name for delete: {name!r}")
    return [
        "gcloud",
        "compute",
        "instances",
        "delete",
        *vm_names,
        f"--project={project_id}",
        f"--zone={zone}",
        "--delete-disks=all",
        "--quiet",
    ]


def _resolve_known_hosts_path(known_hosts_file: Path | str | None = None) -> str:
    if known_hosts_file is not None:
        return str(known_hosts_file)
    return os.environ.get(
        "ATHENA_IAP_KNOWN_HOSTS",
        str(Path.home() / ".ssh" / "athena_plane3_known_hosts"),
    )


def build_iap_ssh_command(
    vm_name: str,
    remote_command: str,
    *,
    zone: str = DEFAULT_ZONE,
    project_id: str = AUTHORIZED_PROJECT_ID,
    known_hosts_file: Path | str | None = None,
) -> list[str]:
    """Build IAP-tunneled `gcloud compute ssh` command with per-run `accept-new` host-key verification."""
    _validate_project_id(project_id)
    if not _RFC1035_RE.match(vm_name):
        raise SpecValidationError(f"Invalid instance name for SSH: {vm_name!r}")
    kh = _resolve_known_hosts_path(known_hosts_file)
    return [
        "gcloud",
        "compute",
        "ssh",
        vm_name,
        f"--project={project_id}",
        f"--zone={zone}",
        "--tunnel-through-iap",
        "--ssh-flag=-oStrictHostKeyChecking=accept-new",
        f"--ssh-flag=-oUserKnownHostsFile={kh}",
        f"--command={remote_command}",
        "--quiet",
    ]


def build_iap_scp_command(
    source: str,
    destination: str,
    *,
    zone: str = DEFAULT_ZONE,
    project_id: str = AUTHORIZED_PROJECT_ID,
    recurse: bool = True,
    compress: bool = True,
    known_hosts_file: Path | str | None = None,
) -> list[str]:
    """Build IAP-tunneled `gcloud compute scp` command with per-run `accept-new` host-key verification."""
    _validate_project_id(project_id)
    kh = _resolve_known_hosts_path(known_hosts_file)
    cmd = [
        "gcloud",
        "compute",
        "scp",
        f"--project={project_id}",
        f"--zone={zone}",
        "--tunnel-through-iap",
        "--scp-flag=-oStrictHostKeyChecking=accept-new",
        f"--scp-flag=-oUserKnownHostsFile={kh}",
    ]
    if recurse:
        cmd.append("--recurse")
    if compress:
        cmd.append("--compress")
    cmd.extend([source, destination, "--quiet"])
    return cmd


def build_gcs_upload_command(
    local_dir: Path,
    gcs_dest_uri: str,
    *,
    project_id: str = AUTHORIZED_PROJECT_ID,
) -> list[str]:
    """Build verified `gcloud storage rsync --recursive` upload command.

    Mirrors contents of `local_dir` directly under `gcs_dest_uri` without nesting the
    local directory basename (`artifacts/`), guaranteeing exact path alignment with `bq load`.
    """
    _validate_project_id(project_id)
    dest_clean = gcs_dest_uri.rstrip("/")
    if not dest_clean.startswith(f"{GCS_ARCHIVE_BUCKET}/"):
        raise SpecValidationError(
            f"GCS destination {gcs_dest_uri!r} MUST reside under {GCS_ARCHIVE_BUCKET}/."
        )
    return [
        "gcloud",
        "storage",
        "rsync",
        "--recursive",
        str(local_dir),
        dest_clean,
        f"--project={project_id}",
        "--quiet",
    ]


def build_bq_load_command(
    table_name: str,
    gcs_parquet_uri: str,
    *,
    project_id: str = AUTHORIZED_PROJECT_ID,
    dataset: str = BQ_DATASET,
) -> list[str]:
    """Build zero-egress `bq load` command from colocated us-central1 GCS to BigQuery."""
    _validate_project_id(project_id)
    if not _BQ_IDENT_RE.match(table_name) or table_name not in CANONICAL_BQ_TABLES:
        raise SpecValidationError(f"Non-canonical BigQuery table name: {table_name!r}")
    if not gcs_parquet_uri.startswith(f"{GCS_ARCHIVE_BUCKET}/"):
        raise SpecValidationError(
            f"BigQuery load URI {gcs_parquet_uri!r} MUST reside under {GCS_ARCHIVE_BUCKET}/."
        )
    return build_bq_command(
        "load",
        [
            "--source_format=PARQUET",
            f"{project_id}:{dataset}.{table_name}",
            gcs_parquet_uri,
        ],
        project_id=project_id,
        global_flags=(f"--location={BQ_LOCATION}",),
    )


def is_turbo_mode_rejection(stderr: str) -> bool:
    """Detect Compute Engine API rejection specifically caused by --turbo-mode."""
    if not stderr:
        return False
    lowered = stderr.lower()
    if any(tok in lowered for tok in ("quota_exceeded", "zone_resource_pool_exhausted", "permission_denied")):
        return False
    return any(pat.search(stderr) for pat in _TURBO_REJECTION_PATTERNS)


def _is_not_found_result(res: CommandResult) -> bool:
    combined = f"{res.stdout}\n{res.stderr}"
    return any(pat.search(combined) for pat in _NOT_FOUND_PATTERNS)

# ---------------------------------------------------------------------------
# Remote Wave Runner Script Generators (W1 - W5)
# ---------------------------------------------------------------------------


def _common_lssd_mount_prelude() -> str:
    return """#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
export PATH="${PATH}:/usr/sbin:/sbin"
ARTIFACTS_DIR="/var/tmp/athena_artifacts"
REPO_DIR="${ATHENA_REPO_DIR:-/var/tmp/athena_repo}"
mkdir -p "${ARTIFACTS_DIR}/parquet" "${ARTIFACTS_DIR}/raw"

mount_lssd() {
  local devs=(/dev/disk/by-id/google-local-nvme-ssd-*)
  if [[ -e "${devs[0]}" ]]; then
    sudo mkdir -p /mnt/lssd
    if ! mountpoint -q /mnt/lssd; then
      if [[ "${#devs[@]}" -gt 1 ]]; then
        if ! command -v mdadm >/dev/null 2>&1; then
          sudo apt-get update -qq
          sudo apt-get install -y --no-install-recommends mdadm
        fi
        sudo mdadm --create /dev/md0 --level=0 --raid-devices="${#devs[@]}" "${devs[@]}" --force --run
        sudo mkfs.ext4 -F -m 0 /dev/md0
        sudo mount -o discard,defaults /dev/md0 /mnt/lssd
      else
        sudo mkfs.ext4 -F -m 0 "${devs[0]}"
        sudo mount -o discard,defaults "${devs[0]}" /mnt/lssd
      fi
      sudo chown "$(id -u):$(id -g)" /mnt/lssd
      sudo chmod 0750 /mnt/lssd
    fi
  fi
}

emit_sha256_manifest() {
  (
    cd "${ARTIFACTS_DIR}"
    find . -type f ! -name 'SHA256SUMS.txt' | sed 's|^\\./||' | sort | while IFS= read -r rel; do
      sha256sum "${rel}"
    done > SHA256SUMS.txt
  )
}
"""


def _debian13_rustup_bootstrap_snippet(*, install_bolt: bool, toolchains: Sequence[str]) -> str:
    tc_list = " ".join(shlex.quote(tc) for tc in toolchains)
    default_tc = shlex.quote(toolchains[0])
    if install_bolt:
        bolt_install_block = """
  if ! sudo apt-get install -y --no-install-recommends bolt-19 libbolt-19-dev 2>/dev/null; then
    if ! sudo apt-get install -y --no-install-recommends bolt-19 2>/dev/null; then
      # Debian 13 `bolt` is Thunderbolt 3 `boltd`, NOT LLVM BOLT.
      # Only fall back to `bolt` when an LLVM BOLT binary exists or the apt pkg provides LLVM BOLT.
      if ! resolve_llvm_bolt >/dev/null 2>&1; then
        if apt-cache show bolt 2>/dev/null | grep -qiE 'llvm|binary optimization|post-link optimizer'; then
          sudo apt-get install -y --no-install-recommends bolt
        fi
      fi
    fi
  fi
  resolve_llvm_bolt >/dev/null
  resolve_merge_fdata >/dev/null"""
        bolt_helpers_block = """
resolve_llvm_bolt() {
  local cand resolved bolt_bin_dir prefix
  if [[ -n "${BOLT_LLVM_BIN_DIR:-}" ]]; then
    bolt_bin_dir="${BOLT_LLVM_BIN_DIR}"
    while [[ "${bolt_bin_dir}" != "/" && "${bolt_bin_dir}" == */ ]]; do
      bolt_bin_dir="${bolt_bin_dir%/}"
    done
    prefix="${bolt_bin_dir}"
    [[ "${prefix}" == "/" ]] && prefix=""
    for cand in "${prefix}/llvm-bolt-19" "${prefix}/llvm-bolt"; do
      if [[ -f "${cand}" && -x "${cand}" ]]; then
        echo "${cand}"
        return 0
      fi
    done
  fi
  for cand in llvm-bolt-19 llvm-bolt; do
    while IFS= read -r resolved; do
      if [[ -n "${resolved}" && -f "${resolved}" && -x "${resolved}" ]]; then
        echo "${resolved}"
        return 0
      fi
    done < <(type -aP "${cand}" 2>/dev/null)
  done
  if [[ -z "${BOLT_LLVM_BIN_DIR+set}" ]]; then
    for cand in "/usr/lib/llvm-19/bin/llvm-bolt-19" "/usr/lib/llvm-19/bin/llvm-bolt"; do
      if [[ -f "${cand}" && -x "${cand}" ]]; then
        echo "${cand}"
        return 0
      fi
    done
  fi
  echo "FATAL: neither llvm-bolt-19 nor llvm-bolt found (Debian 13 requires bolt-19)" >&2
  return 1
}

resolve_merge_fdata() {
  local cand resolved bolt_bin_dir prefix
  if [[ -n "${BOLT_LLVM_BIN_DIR:-}" ]]; then
    bolt_bin_dir="${BOLT_LLVM_BIN_DIR}"
    while [[ "${bolt_bin_dir}" != "/" && "${bolt_bin_dir}" == */ ]]; do
      bolt_bin_dir="${bolt_bin_dir%/}"
    done
    prefix="${bolt_bin_dir}"
    [[ "${prefix}" == "/" ]] && prefix=""
    for cand in "${prefix}/merge-fdata-19" "${prefix}/merge-fdata"; do
      if [[ -f "${cand}" && -x "${cand}" ]]; then
        echo "${cand}"
        return 0
      fi
    done
  fi
  for cand in merge-fdata-19 merge-fdata; do
    while IFS= read -r resolved; do
      if [[ -n "${resolved}" && -f "${resolved}" && -x "${resolved}" ]]; then
        echo "${resolved}"
        return 0
      fi
    done < <(type -aP "${cand}" 2>/dev/null)
  done
  if [[ -z "${BOLT_LLVM_BIN_DIR+set}" ]]; then
    for cand in "/usr/lib/llvm-19/bin/merge-fdata-19" "/usr/lib/llvm-19/bin/merge-fdata"; do
      if [[ -f "${cand}" && -x "${cand}" ]]; then
        echo "${cand}"
        return 0
      fi
    done
  fi
  echo "FATAL: neither merge-fdata-19 nor merge-fdata found (Debian 13 requires bolt-19)" >&2
  return 1
}

resolve_bolt_rt_instr() {
  local arch_dir="/usr/lib/$(uname -m)-linux-gnu"
  local cand
  for cand in \\
    "/usr/lib/llvm-19/lib/libbolt_rt_instr.a" \\
    "${arch_dir}/llvm-19/lib/libbolt_rt_instr.a" \\
    "/usr/lib/libbolt_rt_instr.a" \\
    "${arch_dir}/libbolt_rt_instr.a"; do
    if [[ -f "${cand}" && -r "${cand}" ]]; then
      echo "${cand}"
      return 0
    fi
  done
  return 1
}
"""
    else:
        bolt_install_block = ""
        bolt_helpers_block = ""

    return f"""
{bolt_helpers_block}bootstrap_debian13_rust_env() {{
  sudo apt-get update -qq
  sudo apt-get install -y --no-install-recommends \\
    build-essential pkg-config cmake clang lld llvm linux-perf \\
    iproute2 ethtool curl ca-certificates git openssl unzip \\
    python3 libjemalloc2
  if ! sudo apt-get install -y --no-install-recommends libmimalloc3 2>/dev/null; then
    sudo apt-get install -y --no-install-recommends libmimalloc2.0
  fi{bolt_install_block}
  export PATH="${{HOME}}/.cargo/bin:${{PATH}}"
  if ! command -v rustup >/dev/null 2>&1; then
    local _arch _rustup_target _rustup_sha256 _rustup_url _rustup_dir _rustup_bin
    _arch="$(uname -m)"
    case "${{_arch}}" in
      x86_64|amd64)
        _rustup_target="x86_64-unknown-linux-gnu"
        _rustup_sha256="dda7234360b7f578ca8b0ddcb80145646fa61a67c1720a5abc7051b35c9fcb71"
        ;;
      aarch64|arm64)
        _rustup_target="aarch64-unknown-linux-gnu"
        _rustup_sha256="15f6e4ce9f583b929c996c91562bad6d4454f3281de858b02cdfdef615fac433"
        ;;
      *)
        echo "FATAL: unsupported architecture for pinned rustup-init: ${{_arch}}" >&2
        return 1
        ;;
    esac
    _rustup_url="https://static.rust-lang.org/rustup/archive/1.29.1/${{_rustup_target}}/rustup-init"
    _rustup_dir="$(mktemp -d /tmp/athena_rustup_init.XXXXXX)"
    chmod 0700 "${{_rustup_dir}}"
    _rustup_bin="${{_rustup_dir}}/rustup-init"
    curl --proto '=https' --tlsv1.2 --fail -sSLo "${{_rustup_bin}}" "${{_rustup_url}}"
    test -s "${{_rustup_bin}}"
    echo "${{_rustup_sha256}}  ${{_rustup_bin}}" | sha256sum -c -
    chmod 0700 "${{_rustup_bin}}"
    "${{_rustup_bin}}" -y --no-modify-path --profile minimal --default-toolchain none
    rm -rf "${{_rustup_dir}}"
    export PATH="${{HOME}}/.cargo/bin:${{PATH}}"
  fi
  for _tc in {tc_list}; do
    rustup toolchain install "${{_tc}}" --profile minimal --component llvm-tools-preview
  done
  rustup default {default_tc}
}}

resolve_llvm_profdata() {{
  local tc="$1"
  local sysroot host_triple cand resolved
  sysroot="$(RUSTUP_TOOLCHAIN="${{tc}}" rustc --print sysroot)"
  host_triple="$(RUSTUP_TOOLCHAIN="${{tc}}" rustc -vV | awk '/^host:/ {{print $2}}')"
  cand="${{sysroot}}/lib/rustlib/${{host_triple}}/bin/llvm-profdata"
  if [[ -f "${{cand}}" && -x "${{cand}}" ]]; then
    echo "${{cand}}"
    return 0
  fi
  while IFS= read -r resolved; do
    if [[ -n "${{resolved}}" && -f "${{resolved}}" && -x "${{resolved}}" ]]; then
      echo "${{resolved}}"
      return 0
    fi
  done < <(type -aP llvm-profdata 2>/dev/null)
  echo "FATAL: llvm-profdata not found for Rust toolchain ${{tc}}" >&2
  return 1
}}

resolve_allocator_so() {{
  local alloc="$1"
  local arch_dir="/usr/lib/$(uname -m)-linux-gnu"
  if [[ "${{alloc}}" == "glibc" ]]; then
    echo ""
    return 0
  elif [[ "${{alloc}}" == "jemalloc" ]]; then
    local found
    found="$(ldconfig -p | awk '/libjemalloc\\.so\\.2/ {{print $NF; exit}}')"
    [[ -n "${{found}}" && -r "${{found}}" ]] || found="${{arch_dir}}/libjemalloc.so.2"
    [[ -r "${{found}}" ]] || {{ echo "FATAL: libjemalloc.so.2 not found" >&2; return 1; }}
    echo "${{found}}"
    return 0
  elif [[ "${{alloc}}" == "mimalloc" ]]; then
    local found
    found="$(ldconfig -p | awk '/libmimalloc\\.so/ {{print $NF; exit}}')"
    if [[ -z "${{found}}" || ! -r "${{found}}" ]]; then
      for cand in "${{arch_dir}}/libmimalloc.so.3" "${{arch_dir}}/libmimalloc.so.2" "${{arch_dir}}/libmimalloc.so"; do
        if [[ -r "${{cand}}" ]]; then
          found="${{cand}}"
          break
        fi
      done
    fi
    [[ -n "${{found}}" && -r "${{found}}" ]] || {{ echo "FATAL: libmimalloc shared library not found" >&2; return 1; }}
    echo "${{found}}"
    return 0
  fi
  echo "FATAL: unsupported allocator ${{alloc}}" >&2
  return 1
}}
"""


def _render_cpu_mem_pmu_wave_script(
    *,
    wave_id: str,
    arch: str,
    machine_type: str,
    perf_events: str,
    target_cpus: Sequence[str],
    extra_rustflags: str,
    run_id: str,
    soak_timeout_s: int,
) -> str:
    quoted_run = shlex.quote(run_id)
    cpus_bash = " ".join(shlex.quote(c) for c in target_cpus)
    cpus_json = json.dumps(list(target_cpus))
    enable_bolt = arch in {"x86_64", "arm64"}
    per_cell_soak_s = compute_per_cell_soak_timeout_s(soak_timeout_s, SOAK_MATRIX_CELLS)
    opt_flags = ["FatLTO+CGU1", "PGO", "llvm-bolt --instrument"] if enable_bolt else ["FatLTO+CGU1", "PGO"]
    opt_flags_json = json.dumps(opt_flags)

    if enable_bolt:
        bolt_stage_block = """
    # Stage 3 (x86_64 & ARM64): llvm-bolt/llvm-bolt-19 --instrument + real training + merge-fdata + relink
    LLVM_BOLT_BIN="$(resolve_llvm_bolt)"
    MERGE_FDATA_BIN="$(resolve_merge_fdata)"
    BOLT_RT_LIB=""
    if _rt_cand="$(resolve_bolt_rt_instr 2>/dev/null)"; then
      BOLT_RT_LIB="${_rt_cand}"
    fi
    BOLT_FDATA_DIR="/mnt/lssd/bolt_${tc}_${cpu}_fdata"
    BOLT_DATA="/mnt/lssd/bolt_${tc}_${cpu}_mode_a_cpu.fdata"
    rm -rf "${BOLT_FDATA_DIR}" "${BOLT_DATA}" "${MODE_A_CPU_BIN}.inst" "${MODE_A_CPU_BIN}.bolt"
    mkdir -p "${BOLT_FDATA_DIR}"
    BOLT_INST_ARGS=(--instrument --instrumentation-file="${BOLT_FDATA_DIR}/mode_a_cpu.fdata" --instrumentation-file-append-pid)
    if [[ -n "${BOLT_RT_LIB}" ]]; then
      BOLT_INST_ARGS+=(--runtime-instrumentation-lib="${BOLT_RT_LIB}")
    fi
    "${LLVM_BOLT_BIN}" "${MODE_A_CPU_BIN}" "${BOLT_INST_ARGS[@]}" -o "${MODE_A_CPU_BIN}.inst"
    "${MODE_A_CPU_BIN}.inst" \\
      --arm-a legacy --arm-b breakthrough \\
      --url "${REAL_BENCH_URL}" \\
      --boilerplate-policy main_content_v1 \\
      --charset-mode sniffing_enabled \\
      --threads 1 --pin-cpu 0 --qos interactive \\
      --macroblocks 64 --warmup-blocks 8 --inner-iters 2 \\
      --html-file "${BENCH_HTML}" > "${ARTIFACTS_DIR}/raw/bolt_train_mode_a_cpu_${tc}_${cpu}.json"
    FDATA_FILES=()
    while IFS= read -r -d '' _fd; do
      FDATA_FILES+=("${_fd}")
    done < <(find "${BOLT_FDATA_DIR}" -maxdepth 1 -type f -name '*.fdata*' -size +0c -print0 | sort -z)
    [[ "${#FDATA_FILES[@]}" -gt 0 ]] || { echo "FATAL: no non-empty BOLT .fdata files in ${BOLT_FDATA_DIR}" >&2; exit 1; }
    "${MERGE_FDATA_BIN}" "${FDATA_FILES[@]}" -o "${BOLT_DATA}"
    [[ -s "${BOLT_DATA}" ]] || { echo "FATAL: empty BOLT profile ${BOLT_DATA}" >&2; exit 1; }
    "${LLVM_BOLT_BIN}" "${MODE_A_CPU_BIN}" -o "${MODE_A_CPU_BIN}.bolt" -data="${BOLT_DATA}" \\
      -reorder-blocks=ext-tsp -reorder-functions=hfsort -split-functions -dyno-stats
    [[ -x "${MODE_A_CPU_BIN}.bolt" ]] || { echo "FATAL: BOLT relinked binary missing" >&2; exit 1; }
    MODE_A_CPU_EVAL_BIN="${MODE_A_CPU_BIN}.bolt"
"""
    else:
        bolt_stage_block = """
    # Non-BOLT arch: evaluate PGO+FatLTO+CGU1 binary directly
    MODE_A_CPU_EVAL_BIN="${MODE_A_CPU_BIN}"
"""

    pgo_emit_relocs_flag = " -Clink-arg=-Wl,--emit-relocs" if enable_bolt else ""

    return (
        _common_lssd_mount_prelude()
        + _debian13_rustup_bootstrap_snippet(install_bolt=enable_bolt, toolchains=("1.99.1", "1.100.0"))
        + f"""
RUN_ID={quoted_run}
WAVE_ID={shlex.quote(wave_id)}
SOAK_TIMEOUT_S={int(soak_timeout_s)}
PER_CELL_SOAK_TIMEOUT_S={int(per_cell_soak_s)}
REAL_BENCH_URL={shlex.quote(REAL_BENCH_URL)}
mount_lssd
bootstrap_debian13_rust_env

# 1. System & PMU capability verification
uname -a > "${{ARTIFACTS_DIR}}/raw/uname.txt"
lscpu > "${{ARTIFACTS_DIR}}/raw/lscpu.txt"
sudo sysctl -w kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0 || true
if command -v perf >/dev/null 2>&1; then
  perf list > "${{ARTIFACTS_DIR}}/raw/perf_list.txt" 2>&1 || true
fi

# 2. Hardware PMU counters: Core / IPC / L1 / L2 / Branch / dTLB / iTLB
PERF_EVENTS={shlex.quote(perf_events)}

# 3. Compiler / Optimization Matrix: Rust 1.99.1 vs 1.100.0, FatLTO+CGU1, PGO{" + llvm-bolt --instrument (bolt-19)" if enable_bolt else ""}
RUST_TOOLCHAINS=("1.99.1" "1.100.0")
TARGET_CPUS=({cpus_bash})
EXTRA_RUSTFLAGS={shlex.quote(extra_rustflags)}
ALLOCATORS=("glibc" "jemalloc" "mimalloc")
CGROUP_MEM_MIBS=(128 256 512)
CPU_MAX_SLICES=("100000 100000:100%" "75000 100000:75%" "50000 100000:50%" "25000 100000:25%")

cat > "${{ARTIFACTS_DIR}}/raw/{wave_id.lower()}_execution_plan.json" <<EOF
{{
  "run_id": "${{RUN_ID}}",
  "wave_id": "{wave_id}",
  "arch": "{arch}",
  "machine_type": "{machine_type}",
  "perf_events": "${{PERF_EVENTS}}",
  "rust_toolchains": ["1.99.1", "1.100.0"],
  "optimization_flags": {opt_flags_json},
  "bolt_enabled": {"true" if enable_bolt else "false"},
  "target_cpus": {cpus_json},
  "extra_rustflags": "{extra_rustflags}",
  "real_bench_url": "{REAL_BENCH_URL}",
  "cgroup_v2_memory_mib": [128, 256, 512],
  "cgroup_v2_memory_swap_max": 0,
  "cgroup_v2_psi_enabled": true,
  "soak_pages": 1000000,
  "soak_timeout_s": ${{SOAK_TIMEOUT_S}},
  "per_cell_soak_timeout_s": ${{PER_CELL_SOAK_TIMEOUT_S}},
  "allocators": ["glibc", "jemalloc", "mimalloc"],
  "allocator_preload_mechanism": "LD_PRELOAD",
  "cpu_max_noisy_neighbor_slices": ["100000 100000", "75000 100000", "50000 100000", "25000 100000"]
}}
EOF

WORK_SRC="/mnt/lssd/athena"
if [[ -d "${{REPO_DIR}}" && ! -d "${{WORK_SRC}}" ]]; then
  mkdir -p "${{WORK_SRC}}"
  cp -a "${{REPO_DIR}}/." "${{WORK_SRC}}/"
fi
[[ -f "${{WORK_SRC}}/Cargo.toml" ]] || {{ echo "FATAL: missing ${{WORK_SRC}}/Cargo.toml" >&2; exit 1; }}
CLOUDBENCH_MANIFEST="${{WORK_SRC}}/cloud_experiments/athena_cloudbench/Cargo.toml"
[[ -f "${{CLOUDBENCH_MANIFEST}}" ]] || {{ echo "FATAL: missing ${{CLOUDBENCH_MANIFEST}}" >&2; exit 1; }}

BENCH_HTML="/mnt/lssd/bench_corpus_real.html"
if [[ -f "${{WORK_SRC}}/fixtures/sample_article.html" ]]; then
  cp "${{WORK_SRC}}/fixtures/sample_article.html" "${{BENCH_HTML}}"
else
  cat > "${{BENCH_HTML}}" <<'__HTML__'
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>HTML - Athena Plane-3 Corpus</title></head>
<body>
  <header><nav><a href="/wiki/Main_Page">Main Page</a></nav></header>
  <main>
    <article>
      <h1>HyperText Markup Language</h1>
      <p>HTML is the standard markup language for documents designed to be displayed in a web browser.</p>
      <table>
        <thead><tr><th>Standard</th><th>Year</th><th>Organization</th></tr></thead>
        <tbody>
          <tr><td>HTML 4.01</td><td>1999</td><td>W3C</td></tr>
          <tr><td>HTML5</td><td>2014</td><td>WHATWG</td></tr>
        </tbody>
      </table>
      <pre><code class="language-rust">fn extract(bytes: &amp;[u8]) -&gt; usize {{ bytes.len() }}</code></pre>
    </article>
  </main>
</body>
</html>
__HTML__
fi

LAST_MODE_A_CPU_BIN=""
LAST_MODE_A_MEM_BIN=""
LAST_MODE_B_POOL_BIN=""
LAST_CORE_PROBE_BIN=""

for tc in "${{RUST_TOOLCHAINS[@]}}"; do
  LLVM_PROFDATA="$(resolve_llvm_profdata "${{tc}}")"
  for cpu in "${{TARGET_CPUS[@]}}"; do
    export RUSTUP_TOOLCHAIN="${{tc}}"
    export CARGO_PROFILE_RELEASE_LTO=fat
    export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
    TARGET_DIR="/mnt/lssd/target_${{tc}}_${{cpu}}"
    CB_TARGET_DIR="/mnt/lssd/cb_target_${{tc}}_${{cpu}}"
    PGO_DIR="/mnt/lssd/pgo_${{tc}}_${{cpu}}"
    rm -rf "${{PGO_DIR}}" && mkdir -p "${{PGO_DIR}}"

    echo "[${{WAVE_ID}}] toolchain=${{tc}} target_cpu=${{cpu}} FatLTO+CGU1 PGO" >> "${{ARTIFACTS_DIR}}/raw/{wave_id.lower()}_steps.log"

    # Stage 1: FatLTO+CGU1 + PGO profile-generate (core_probe --features research-probes + athena_cloudbench)
    RUSTFLAGS="-Ctarget-cpu=${{cpu}} ${{EXTRA_RUSTFLAGS}} -Cprofile-generate=${{PGO_DIR}}" \\
      cargo build --manifest-path "${{WORK_SRC}}/Cargo.toml" --release \\
        --features research-probes --bin core_probe --target-dir "${{TARGET_DIR}}"
    RUSTFLAGS="-Ctarget-cpu=${{cpu}} ${{EXTRA_RUSTFLAGS}} -Cprofile-generate=${{PGO_DIR}}" \\
      cargo build --manifest-path "${{CLOUDBENCH_MANIFEST}}" --release \\
        --features engine --bin mode_a_cpu --bin mode_a_mem --bin mode_b_pool --target-dir "${{CB_TARGET_DIR}}"

    CORE_PROBE_BIN="${{TARGET_DIR}}/release/core_probe"
    MODE_A_CPU_BIN="${{CB_TARGET_DIR}}/release/mode_a_cpu"
    MODE_A_MEM_BIN="${{CB_TARGET_DIR}}/release/mode_a_mem"
    MODE_B_POOL_BIN="${{CB_TARGET_DIR}}/release/mode_b_pool"

    # Real PGO training runs (STRICT fail-closed: ZERO || true profile poisoning!)
    LLVM_PROFILE_FILE="${{PGO_DIR}}/mode_a_cpu_%p_%m.profraw" \\
      "${{MODE_A_CPU_BIN}}" \\
        --arm-a legacy --arm-b breakthrough \\
        --url "${{REAL_BENCH_URL}}" \\
        --boilerplate-policy main_content_v1 \\
        --charset-mode sniffing_enabled \\
        --threads 1 --pin-cpu 0 --qos interactive \\
        --macroblocks 64 --warmup-blocks 8 --inner-iters 2 \\
        --html-file "${{BENCH_HTML}}" > "${{ARTIFACTS_DIR}}/raw/pgo_train_mode_a_cpu_${{tc}}_${{cpu}}.json"

    LLVM_PROFILE_FILE="${{PGO_DIR}}/mode_a_mem_%p_%m.profraw" \\
      "${{MODE_A_MEM_BIN}}" \\
        --contender breakthrough \\
        --url "${{REAL_BENCH_URL}}" \\
        --boilerplate-policy main_content_v1 \\
        --charset-mode sniffing_enabled \\
        --threads 1 --pin-cpu 0 --qos interactive \\
        --html-file "${{BENCH_HTML}}" > "${{ARTIFACTS_DIR}}/raw/pgo_train_mode_a_mem_${{tc}}_${{cpu}}.json"

    LLVM_PROFILE_FILE="${{PGO_DIR}}/mode_b_pool_%p_%m.profraw" \\
      "${{MODE_B_POOL_BIN}}" \\
        --contender breakthrough \\
        --url "${{REAL_BENCH_URL}}" \\
        --boilerplate-policy main_content_v1 \\
        --charset-mode sniffing_enabled \\
        --workers 4 --pin-cpu 0 --qos worker \\
        --soft-budget-ms 50 --watchdog-ms 250 \\
        --jsonl-out "${{ARTIFACTS_DIR}}/raw/pgo_train_mode_b_${{tc}}_${{cpu}}.jsonl" \\
        --summary-out "${{ARTIFACTS_DIR}}/raw/pgo_train_mode_b_${{tc}}_${{cpu}}_summary.json" \\
        < "${{BENCH_HTML}}"

    LLVM_PROFILE_FILE="${{PGO_DIR}}/core_probe_%p_%m.profraw" \\
      "${{CORE_PROBE_BIN}}" theory-matrix - 20 > "${{ARTIFACTS_DIR}}/raw/pgo_train_core_probe_${{tc}}_${{cpu}}.json"

    # Fail-closed check: non-empty .profraw files MUST exist before llvm-profdata merge
    find "${{PGO_DIR}}" -maxdepth 1 -name '*.profraw' -size +0c | grep -q . || {{
      echo "FATAL: no non-empty .profraw files generated in ${{PGO_DIR}}" >&2
      exit 1
    }}
    "${{LLVM_PROFDATA}}" merge -o "${{PGO_DIR}}/merged.profdata" "${{PGO_DIR}}"/*.profraw
    [[ -s "${{PGO_DIR}}/merged.profdata" ]] || {{ echo "FATAL: merged.profdata is empty" >&2; exit 1; }}

    # Stage 2: PGO profile-use rebuild
    RUSTFLAGS="-Ctarget-cpu=${{cpu}} ${{EXTRA_RUSTFLAGS}} -Cprofile-use=${{PGO_DIR}}/merged.profdata{pgo_emit_relocs_flag}" \\
      cargo build --manifest-path "${{WORK_SRC}}/Cargo.toml" --release \\
        --features research-probes --bin core_probe --target-dir "${{TARGET_DIR}}"
    RUSTFLAGS="-Ctarget-cpu=${{cpu}} ${{EXTRA_RUSTFLAGS}} -Cprofile-use=${{PGO_DIR}}/merged.profdata{pgo_emit_relocs_flag}" \\
      cargo build --manifest-path "${{CLOUDBENCH_MANIFEST}}" --release \\
        --features engine --bin mode_a_cpu --bin mode_a_mem --bin mode_b_pool --target-dir "${{CB_TARGET_DIR}}"
{bolt_stage_block}
    # Measure Hardware PMU counters on optimized mode_a_cpu, mode_a_mem, and core_probe
    perf stat -x, -e "${{PERF_EVENTS}}" -o "${{ARTIFACTS_DIR}}/raw/perf_mode_a_cpu_${{tc}}_${{cpu}}.csv" -- \\
      "${{MODE_A_CPU_EVAL_BIN}}" \\
        --arm-a legacy --arm-b breakthrough \\
        --url "${{REAL_BENCH_URL}}" \\
        --boilerplate-policy main_content_v1 \\
        --charset-mode sniffing_enabled \\
        --threads 1 --pin-cpu 0 --qos interactive \\
        --macroblocks 64 --warmup-blocks 8 --inner-iters 2 \\
        --html-file "${{BENCH_HTML}}" > "${{ARTIFACTS_DIR}}/raw/mode_a_cpu_${{tc}}_${{cpu}}.json"

    perf stat -x, -e "${{PERF_EVENTS}}" -o "${{ARTIFACTS_DIR}}/raw/perf_mode_a_mem_${{tc}}_${{cpu}}.csv" -- \\
      "${{MODE_A_MEM_BIN}}" \\
        --contender breakthrough \\
        --url "${{REAL_BENCH_URL}}" \\
        --boilerplate-policy main_content_v1 \\
        --charset-mode sniffing_enabled \\
        --threads 1 --pin-cpu 0 --qos interactive \\
        --html-file "${{BENCH_HTML}}" > "${{ARTIFACTS_DIR}}/raw/mode_a_mem_${{tc}}_${{cpu}}.json"

    perf stat -x, -e "${{PERF_EVENTS}}" -o "${{ARTIFACTS_DIR}}/raw/perf_core_probe_${{tc}}_${{cpu}}.csv" -- \\
      "${{CORE_PROBE_BIN}}" theory-matrix - 25 > "${{ARTIFACTS_DIR}}/raw/core_probe_${{tc}}_${{cpu}}.json"

    LAST_MODE_A_CPU_BIN="${{MODE_A_CPU_EVAL_BIN}}"
    LAST_MODE_A_MEM_BIN="${{MODE_A_MEM_BIN}}"
    LAST_MODE_B_POOL_BIN="${{MODE_B_POOL_BIN}}"
    LAST_CORE_PROBE_BIN="${{CORE_PROBE_BIN}}"
  done
done

# 4. 1M-page cgroups v2 (128/256/512 MiB, MemorySwapMax=0, PSI) LD_PRELOAD glibc/jemalloc/mimalloc soak
for alloc in "${{ALLOCATORS[@]}}"; do
  ALLOC_SO="$(resolve_allocator_so "${{alloc}}")"
  for mem_mib in "${{CGROUP_MEM_MIBS[@]}}"; do
    echo "[${{WAVE_ID}}] soak alloc=${{alloc}} ld_preload=${{ALLOC_SO:-none}} mem=${{mem_mib}}MiB MemorySwapMax=0 pages=1000000 per_cell_timeout_s=${{PER_CELL_SOAK_TIMEOUT_S}}" >> "${{ARTIFACTS_DIR}}/raw/{wave_id.lower()}_steps.log"
    PSI_BEFORE="$(cat /proc/pressure/memory 2>/dev/null || echo 'unavailable')"
    SOAK_UNIT="athena-soak-{wave_id.lower()}-${{alloc}}-${{mem_mib}}-$$"
    MEM_EVENTS_FILE="${{ARTIFACTS_DIR}}/raw/memory_events_${{alloc}}_${{mem_mib}}m.txt"
    rm -f "${{MEM_EVENTS_FILE}}"
    cell_rc=0
    if [[ -n "${{ALLOC_SO}}" ]]; then
      sudo timeout --kill-after=15 "${{PER_CELL_SOAK_TIMEOUT_S}}" systemd-run --scope --unit="${{SOAK_UNIT}}" \
        -p "CollectMode=inactive-or-failed" -p "MemoryMax=${{mem_mib}}M" -p "MemorySwapMax=0" -p "MemoryAccounting=yes" -p "CPUAccounting=yes" \
        -E "LD_PRELOAD=${{ALLOC_SO}}" \
        bash -c 'ev="$1"; shift; cg="$(grep "^0::" /proc/self/cgroup 2>/dev/null | cut -d: -f3- || true)"; rc=0; "$@" || rc=$?; if [[ -n "$cg" && -r "/sys/fs/cgroup${{cg}}/memory.events" ]]; then cat "/sys/fs/cgroup${{cg}}/memory.events" > "$ev" 2>/dev/null || true; fi; exit "$rc"' _ "${{MEM_EVENTS_FILE}}" \
        "${{LAST_MODE_A_MEM_BIN}}" \
          --contender breakthrough \
          --url "${{REAL_BENCH_URL}}" \
          --boilerplate-policy main_content_v1 \
          --charset-mode sniffing_enabled \
          --threads 1 --pin-cpu 0 --qos interactive \
          --html-file "${{BENCH_HTML}}" > "${{ARTIFACTS_DIR}}/raw/soak_${{alloc}}_${{mem_mib}}m.json" || cell_rc=$?
    else
      sudo timeout --kill-after=15 "${{PER_CELL_SOAK_TIMEOUT_S}}" systemd-run --scope --unit="${{SOAK_UNIT}}" \
        -p "CollectMode=inactive-or-failed" -p "MemoryMax=${{mem_mib}}M" -p "MemorySwapMax=0" -p "MemoryAccounting=yes" -p "CPUAccounting=yes" \
        bash -c 'ev="$1"; shift; cg="$(grep "^0::" /proc/self/cgroup 2>/dev/null | cut -d: -f3- || true)"; rc=0; "$@" || rc=$?; if [[ -n "$cg" && -r "/sys/fs/cgroup${{cg}}/memory.events" ]]; then cat "/sys/fs/cgroup${{cg}}/memory.events" > "$ev" 2>/dev/null || true; fi; exit "$rc"' _ "${{MEM_EVENTS_FILE}}" \
        "${{LAST_MODE_A_MEM_BIN}}" \
          --contender breakthrough \
          --url "${{REAL_BENCH_URL}}" \
          --boilerplate-policy main_content_v1 \
          --charset-mode sniffing_enabled \
          --threads 1 --pin-cpu 0 --qos interactive \
          --html-file "${{BENCH_HTML}}" > "${{ARTIFACTS_DIR}}/raw/soak_${{alloc}}_${{mem_mib}}m.json" || cell_rc=$?
    fi
    SYSTEMD_SCOPE_RESULT=""
    SYSTEMD_CGROUP_PATH=""
    if command -v systemctl >/dev/null 2>&1; then
      SYSTEMD_SCOPE_RESULT="$(systemctl show --property=Result --value "${{SOAK_UNIT}}.scope" 2>/dev/null || true)"
      SYSTEMD_CGROUP_PATH="$(systemctl show --property=ControlGroup --value "${{SOAK_UNIT}}.scope" 2>/dev/null || true)"
      if [[ ! -s "${{MEM_EVENTS_FILE}}" && -n "${{SYSTEMD_CGROUP_PATH}}" && -r "/sys/fs/cgroup${{SYSTEMD_CGROUP_PATH}}/memory.events" ]]; then
        cat "/sys/fs/cgroup${{SYSTEMD_CGROUP_PATH}}/memory.events" > "${{MEM_EVENTS_FILE}}" 2>/dev/null || true
      fi
      if [[ -n "${{SYSTEMD_SCOPE_RESULT}}" ]]; then
        sudo systemctl reset-failed "${{SOAK_UNIT}}.scope" 2>/dev/null || true
      fi
    fi
    CGROUP_MEM_EVENTS="$(cat "${{MEM_EVENTS_FILE}}" 2>/dev/null || true)"
    PSI_AFTER="$(cat /proc/pressure/memory 2>/dev/null || echo 'unavailable')"
    cell_signal="none"
    cell_outcome="ok"
    case "${{cell_rc}}" in
      0) cell_signal="none"; cell_outcome="ok" ;;
      124) cell_signal="SIGTERM"; cell_outcome="timeout_sigterm" ;;
      137) cell_signal="SIGKILL"; cell_outcome="sigkill_disambiguated" ;;
      134) cell_signal="SIGABRT"; cell_outcome="sigabrt_oom_or_abort" ;;
      *)
        if [[ "${{cell_rc}}" -gt 128 ]]; then
          cell_signal="SIG_$((cell_rc - 128))"
        else
          cell_signal="exit_${{cell_rc}}"
        fi
        cell_outcome="unexpected_error"
        ;;
    esac
    echo "[${{WAVE_ID}}] soak_done alloc=${{alloc}} mem=${{mem_mib}}MiB cell_rc=${{cell_rc}} signal=${{cell_signal}} outcome=${{cell_outcome}} scope_result=${{SYSTEMD_SCOPE_RESULT:-none}}" >> "${{ARTIFACTS_DIR}}/raw/{wave_id.lower()}_steps.log"
    python3 - "${{ARTIFACTS_DIR}}/raw/psi_${{alloc}}_${{mem_mib}}m.json" "${{alloc}}" "${{ALLOC_SO}}" "${{mem_mib}}" "${{PSI_BEFORE}}" "${{PSI_AFTER}}" "${{cell_rc}}" "${{CGROUP_MEM_EVENTS}}" "${{SYSTEMD_SCOPE_RESULT}}" <<'__PY_PSI__'
import json, sys
from pathlib import Path
rc = int(sys.argv[7])
mem_events_raw = sys.argv[8]
scope_result = sys.argv[9].strip()
oom_kill_count = None
for line in mem_events_raw.splitlines():
    parts = line.strip().split()
    if len(parts) >= 2 and parts[0] == "oom_kill":
        try:
            oom_kill_count = int(parts[1])
        except ValueError:
            oom_kill_count = None
        break
if rc == 0:
    oom_killed = False
    timed_out = False
    exit_signal = None
    exit_classification = "ok"
elif rc == 124:
    oom_killed = False
    timed_out = True
    exit_signal = "SIGTERM"
    exit_classification = "timeout_sigterm"
elif rc == 134:
    oom_killed = True
    timed_out = False
    exit_signal = "SIGABRT"
    exit_classification = "sigabrt_oom_or_alloc_abort"
elif rc == 137:
    exit_signal = "SIGKILL"
    if (oom_kill_count is not None and oom_kill_count > 0) or scope_result == "oom-kill":
        oom_killed = True
        timed_out = False
        exit_classification = "cgroup_oom_kill"
    elif (oom_kill_count is not None and oom_kill_count == 0) or (scope_result and scope_result != "oom-kill"):
        oom_killed = False
        timed_out = True
        exit_classification = "timeout_sigkill"
    else:
        oom_killed = False
        timed_out = True
        exit_classification = "sigkill_timeout_unconfirmed_oom"
else:
    oom_killed = False
    timed_out = False
    exit_signal = f"SIG_{{rc - 128}}" if rc > 128 else None
    exit_classification = f"unexpected_exit_{{rc}}"
Path(sys.argv[1]).write_text(json.dumps({{
    "allocator": sys.argv[2],
    "ld_preload": sys.argv[3],
    "memory_max_mib": int(sys.argv[4]),
    "memory_swap_max": 0,
    "exit_code": rc,
    "oom_killed": oom_killed,
    "timed_out": timed_out,
    "timeout_sigterm": rc == 124,
    "timeout_or_oom_sigkill": rc == 137,
    "cgroup_oom_kill_count": oom_kill_count,
    "systemd_scope_result": scope_result or None,
    "exit_signal": exit_signal,
    "exit_classification": exit_classification,
    "psi_memory_before": sys.argv[5],
    "psi_memory_after": sys.argv[6],
}}, indent=2), encoding="utf-8")
__PY_PSI__
    if [[ "${{cell_rc}}" -ne 0 && "${{cell_rc}}" -ne 137 && "${{cell_rc}}" -ne 134 && "${{cell_rc}}" -ne 124 ]]; then
      echo "FATAL: unexpected soak failure alloc=${{alloc}} mem=${{mem_mib}}MiB rc=${{cell_rc}} signal=${{cell_signal}} outcome=${{cell_outcome}}" >&2
      exit "${{cell_rc}}"
    fi
  done
done

# 5. cgroups v2 cpu.max noisy-neighbor tail sweep
for spec in "${{CPU_MAX_SLICES[@]}}"; do
  slice="${{spec%%:*}}"
  quota="${{spec##*:}}"
  echo "[${{WAVE_ID}}] cpu.max=${{slice}} CPUQuota=${{quota}}" >> "${{ARTIFACTS_DIR}}/raw/{wave_id.lower()}_steps.log"
  sudo systemd-run --scope -p "CPUAccounting=yes" -p "CPUQuota=${{quota}}" \\
    "${{LAST_MODE_A_CPU_BIN}}" \\
      --arm-a legacy --arm-b breakthrough \\
      --url "${{REAL_BENCH_URL}}" \\
      --boilerplate-policy main_content_v1 \\
      --charset-mode sniffing_enabled \\
      --threads 1 --pin-cpu 0 --qos interactive \\
      --macroblocks 64 --warmup-blocks 8 --inner-iters 2 \\
      --html-file "${{BENCH_HTML}}" > "${{ARTIFACTS_DIR}}/raw/cpumax_${{quota%%%}}.json"
done

emit_sha256_manifest
"""
    )


def render_w1_x86_sut_script(run_id: str, soak_timeout_s: int = 7200) -> str:
    """Render W1 c4-standard-24-lssd x86_64 CPU/Mem/PMU/Toolchain/PGO/BOLT/cgroup soak script."""
    return _render_cpu_mem_pmu_wave_script(
        wave_id="W1",
        arch="x86_64",
        machine_type="c4-standard-24-lssd",
        perf_events=(
            "cycles,instructions,L1-dcache-loads,L1-dcache-load-misses,"
            "L1-icache-load-misses,l2_rqsts.references,l2_rqsts.miss,"
            "branches,branch-misses,dTLB-loads,dTLB-load-misses,iTLB-loads,iTLB-load-misses"
        ),
        target_cpus=("x86-64-v3", "x86-64-v4"),
        extra_rustflags="",
        run_id=run_id,
        soak_timeout_s=soak_timeout_s,
    )


def render_w2_arm64_sut_script(run_id: str, soak_timeout_s: int = 7200) -> str:
    """Render W2 c4a-standard-16-lssd ARM64 Axion Neoverse-V2 LSE + BOLT-19 full Linux mirror."""
    return _render_cpu_mem_pmu_wave_script(
        wave_id="W2",
        arch="arm64",
        machine_type="c4a-standard-16-lssd",
        perf_events=(
            "cycles,instructions,L1-dcache-loads,L1-dcache-load-misses,"
            "L1-icache-load-misses,l2d_cache,l2d_cache_refill,"
            "branch-instructions,branch-misses,dTLB-loads,dTLB-load-misses,iTLB-loads,iTLB-load-misses"
        ),
        target_cpus=("neoverse-v2",),
        extra_rustflags="-Ctarget-feature=+lse",
        run_id=run_id,
        soak_timeout_s=soak_timeout_s,
    )

def render_two_vm_sut_script(wave_id: str, arch: str, machine_type: str, run_id: str) -> str:
    """Render 2-phase (start/stop) SUT daemon script running real TLS `h2_torture_origin` + TLS-fronted `mcp_sdk/rust`."""
    return (
        _common_lssd_mount_prelude()
        + _debian13_rustup_bootstrap_snippet(install_bolt=False, toolchains=("1.99.1",))
        + f"""
RUN_ID={shlex.quote(run_id)}
WAVE_ID={shlex.quote(wave_id)}
SUT_PHASE="${{SUT_PHASE:-start}}"
SUT_PORT="${{SUT_PORT:-18080}}"
MCP_PORT="${{MCP_PORT:-18081}}"
MCP_INNER_PORT="${{MCP_INNER_PORT:-18082}}"
H2_PID_FILE="/var/tmp/athena_sut_h2_${{WAVE_ID}}.pid"
MCP_PID_FILE="/var/tmp/athena_sut_mcp_${{WAVE_ID}}.pid"
MCP_TLS_PID_FILE="/var/tmp/athena_sut_mcp_tls_${{WAVE_ID}}.pid"
TLS_DIR="/var/tmp/athena_sut_tls"
TOKEN_FILE="/var/tmp/.athena_l03_token"
WORK_SRC="/mnt/lssd/athena"

detect_primary_nic() {{
  local detected
  detected="$(ip -o -4 route show to default | awk '{{for(i=1;i<=NF;i++) if($i=="dev"){{print $(i+1); exit}}}}')"
  if [[ -z "${{detected}}" ]]; then
    detected="$(ip -o link show | awk -F': ' '$2 != "lo" {{print $2; exit}}')"
  fi
  [[ -n "${{detected}}" ]] || {{ echo "FATAL: unable to detect primary VPC NIC" >&2; return 1; }}
  echo "${{detected}}"
}}

detect_nic_ipv4() {{
  local nic="$1"
  local ip4
  ip4="$(ip -o -4 addr show dev "${{nic}}" | awk '{{print $4}}' | cut -d/ -f1 | head -n1)"
  [[ -n "${{ip4}}" ]] || {{ echo "FATAL: unable to detect VPC IPv4 on ${{nic}}" >&2; return 1; }}
  echo "${{ip4}}"
}}

start_sut_daemon() {{
  mount_lssd
  bootstrap_debian13_rust_env

  if [[ -z "${{ATHENA_L03_AUTH_TOKEN:-}}" && -f "${{TOKEN_FILE}}" ]]; then
    chmod 0600 "${{TOKEN_FILE}}"
    ATHENA_L03_AUTH_TOKEN="$(tr -d '\\r\\n' < "${{TOKEN_FILE}}")"
  fi
  MCP_AUTH_TOKEN="${{ATHENA_L03_AUTH_TOKEN:?FATAL: ATHENA_L03_AUTH_TOKEN must be set (fail-closed)}}"

  NIC="$(detect_primary_nic)"
  SUT_BIND_IP="$(detect_nic_ipv4 "${{NIC}}")"
  ip -j addr show dev "${{NIC}}" > "${{ARTIFACTS_DIR}}/raw/nic_addr.json" || true
  ip -s -j link show dev "${{NIC}}" > "${{ARTIFACTS_DIR}}/raw/nic_stats_before.json" || true

  if [[ -d "${{REPO_DIR}}" && ! -d "${{WORK_SRC}}" ]]; then
    mkdir -p "${{WORK_SRC}}"
    cp -a "${{REPO_DIR}}/." "${{WORK_SRC}}/"
  fi
  H2_MANIFEST="${{WORK_SRC}}/cloud_experiments/h2_torture_origin/Cargo.toml"
  MCP_MANIFEST="${{WORK_SRC}}/cloud_experiments/mcp_sdk/rust/Cargo.toml"
  [[ -f "${{WORK_SRC}}/Cargo.toml" ]] || {{ echo "FATAL: missing ${{WORK_SRC}}/Cargo.toml" >&2; exit 1; }}
  [[ -f "${{H2_MANIFEST}}" ]] || {{ echo "FATAL: missing ${{H2_MANIFEST}}" >&2; exit 1; }}
  [[ -f "${{MCP_MANIFEST}}" ]] || {{ echo "FATAL: missing ${{MCP_MANIFEST}}" >&2; exit 1; }}

  export RUSTUP_TOOLCHAIN="1.99.1"
  cargo build --manifest-path "${{WORK_SRC}}/Cargo.toml" --release --features research-probes --bin core_probe
  cargo build --manifest-path "${{H2_MANIFEST}}" --release
  cargo build --manifest-path "${{MCP_MANIFEST}}" --release

  CORE_PROBE_BIN="${{WORK_SRC}}/target/release/core_probe"
  H2_BIN="${{WORK_SRC}}/cloud_experiments/h2_torture_origin/target/release/h2_torture_origin"
  MCP_BIN="${{WORK_SRC}}/cloud_experiments/mcp_sdk/rust/target/release/athena-mcp-rust-fixture"
  [[ -x "${{H2_BIN}}" ]] || {{ echo "FATAL: h2_torture_origin binary missing at ${{H2_BIN}}" >&2; exit 1; }}
  [[ -x "${{MCP_BIN}}" ]] || {{ echo "FATAL: athena-mcp-rust-fixture binary missing at ${{MCP_BIN}}" >&2; exit 1; }}

  rm -rf "${{TLS_DIR}}"
  mkdir -p "${{TLS_DIR}}"
  chmod 0700 "${{TLS_DIR}}"
  (
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes \
      -keyout "${{TLS_DIR}}/sut_ca.key" -out "${{TLS_DIR}}/sut_ca.pem" \
      -days 1 -subj "/CN=AthenaPlane3SUTCA-${{RUN_ID}}" \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign"
    cat > "${{TLS_DIR}}/leaf_ext.cnf" <<EXTEOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:origin.athena.test,DNS:localhost,IP:${{SUT_BIND_IP}},IP:127.0.0.1
EXTEOF
    openssl req -newkey rsa:2048 -nodes \
      -keyout "${{TLS_DIR}}/sut_key.pem" -out "${{TLS_DIR}}/sut_leaf.csr" \
      -subj "/CN=origin.athena.test"
    openssl x509 -req -in "${{TLS_DIR}}/sut_leaf.csr" \
      -CA "${{TLS_DIR}}/sut_ca.pem" -CAkey "${{TLS_DIR}}/sut_ca.key" -CAcreateserial \
      -out "${{TLS_DIR}}/sut_cert.pem" -days 1 -extfile "${{TLS_DIR}}/leaf_ext.cnf"
  )
  chmod 0644 "${{TLS_DIR}}/sut_ca.pem" "${{TLS_DIR}}/sut_cert.pem"
  chmod 0600 "${{TLS_DIR}}/sut_ca.key" "${{TLS_DIR}}/sut_key.pem"
  cp "${{TLS_DIR}}/sut_ca.pem" "${{ARTIFACTS_DIR}}/raw/sut_ca.pem"

  cat > "${{ARTIFACTS_DIR}}/raw/${{WAVE_ID}}_sut_plan.json" <<EOF
{{
  "run_id": "${{RUN_ID}}",
  "wave_id": "${{WAVE_ID}}",
  "role": "sut",
  "arch": "{arch}",
  "machine_type": "{machine_type}",
  "nic": "${{NIC}}",
  "sut_bind_ip": "${{SUT_BIND_IP}}",
  "h2_listen_addr": "${{SUT_BIND_IP}}:${{SUT_PORT}}",
  "mcp_listen_addr": "${{SUT_BIND_IP}}:${{MCP_PORT}}",
  "mcp_tls_enabled": true,
  "mcp_max_inflight": 64,
  "mcp_allowed_origins": "https://${{SUT_BIND_IP}}:${{MCP_PORT}}",
  "workloads": [
    "C2_200k_to_1M_hawkes_poisson",
    "C7_1_to_512_mcp_sessions",
    "sch_netem_wan_1ms_60ms_180ms_gemodel_tbf",
    "tls13_cold_vs_resumed",
    "dns_saturation_dualstack_netns_happy_eyeballs"
  ]
}}
EOF

  ulimit -n 65536 2>/dev/null || true

  # 1. Start real h2_torture_origin bound directly to the SUT VPC interface IP with verified CA/leaf certs
  nohup "${{H2_BIN}}" --bind "${{SUT_BIND_IP}}:${{SUT_PORT}}" \
    --ca-pem "${{TLS_DIR}}/sut_ca.pem" \
    --cert-pem "${{TLS_DIR}}/sut_cert.pem" \
    --key-pem "${{TLS_DIR}}/sut_key.pem" \
    --alpn "h2,http/1.1" --wire-mode auto \
    </dev/null > "${{ARTIFACTS_DIR}}/raw/h2_torture_origin_banner.jsonl" \
    2> "${{ARTIFACTS_DIR}}/raw/h2_torture_origin.err.log" &
  echo $! > "${{H2_PID_FILE}}"

  # 2. Start real mcp_sdk/rust (athena-mcp-rust-fixture) on loopback behind SUT TLS terminator
  nohup env \
    ATHENA_MCP_BIND_HOST="127.0.0.1" \
    ATHENA_MCP_ALLOWED_ORIGINS="https://${{SUT_BIND_IP}}:${{MCP_PORT}},http://${{SUT_BIND_IP}}:${{MCP_PORT}},http://127.0.0.1:${{MCP_INNER_PORT}}" \
    ATHENA_MCP_PERSISTENT_MAX_CONCURRENCY="512" \
    ATHENA_MCP_MAX_INFLIGHT="64" \
    ATHENA_MCP_HEADER_TIMEOUT_MS="15000" \
    ATHENA_L03_AUTH_TOKEN="${{MCP_AUTH_TOKEN}}" \
    ATHENA_CORE_PROBE_BIN="${{CORE_PROBE_BIN}}" \
    "${{MCP_BIN}}" http-persistent "${{MCP_INNER_PORT}}" \
    </dev/null > "${{ARTIFACTS_DIR}}/raw/mcp_rust_server.out.log" \
    2> "${{ARTIFACTS_DIR}}/raw/mcp_rust_server.err.log" &
  echo $! > "${{MCP_PID_FILE}}"

  # 3. Terminate TLS 1.3 cleanly on VPC IP:${{MCP_PORT}} forwarding to 127.0.0.1:${{MCP_INNER_PORT}}
  cat > "${{TLS_DIR}}/mcp_tls_proxy.py" <<'__PY_TLS_PROXY__'
import asyncio, ssl, sys

bind_ip, ext_port, inner_ip, inner_port, cert_pem, key_pem = (
    sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), sys.argv[5], sys.argv[6]
)

async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
            else:
                writer.close()
        except Exception:
            pass

async def _handle(cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
    try:
        ur, uw = await asyncio.open_connection(inner_ip, inner_port)
    except Exception:
        cw.close()
        return
    try:
        await asyncio.gather(_pipe(cr, uw), _pipe(ur, cw), return_exceptions=True)
    finally:
        for w in (uw, cw):
            try:
                w.close()
            except Exception:
                pass

async def _main() -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
    srv = await asyncio.start_server(
        _handle, bind_ip, ext_port, ssl=ctx, reuse_address=True, backlog=1024
    )
    async with srv:
        await srv.serve_forever()

asyncio.run(_main())
__PY_TLS_PROXY__
  chmod 0700 "${{TLS_DIR}}/mcp_tls_proxy.py"
  nohup python3 -u "${{TLS_DIR}}/mcp_tls_proxy.py" "${{SUT_BIND_IP}}" "${{MCP_PORT}}" "127.0.0.1" "${{MCP_INNER_PORT}}" "${{TLS_DIR}}/sut_cert.pem" "${{TLS_DIR}}/sut_key.pem"     </dev/null > "${{ARTIFACTS_DIR}}/raw/mcp_tls_proxy.out.log"     2> "${{ARTIFACTS_DIR}}/raw/mcp_tls_proxy.err.log" &
  echo $! > "${{MCP_TLS_PID_FILE}}"

  H2_READY=0
  MCP_READY=0
  for _i in $(seq 1 45); do
    if [[ "${{H2_READY}}" -eq 0 ]] && python3 -c "import socket,ssl; ctx=ssl.create_default_context(cafile='${{TLS_DIR}}/sut_ca.pem'); s=socket.create_connection(('${{SUT_BIND_IP}}', int('${{SUT_PORT}}')), 1); ts=ctx.wrap_socket(s, server_hostname='origin.athena.test'); ts.close()" 2>/dev/null; then
      H2_READY=1
    fi
    if [[ "${{MCP_READY}}" -eq 0 ]] && python3 -c "import socket,ssl; ctx=ssl.create_default_context(cafile='${{TLS_DIR}}/sut_ca.pem'); s=socket.create_connection(('${{SUT_BIND_IP}}', int('${{MCP_PORT}}')), 1); ts=ctx.wrap_socket(s, server_hostname='${{SUT_BIND_IP}}'); ts.close()" 2>/dev/null; then
      MCP_READY=1
    fi
    if [[ "${{H2_READY}}" -eq 1 && "${{MCP_READY}}" -eq 1 ]]; then
      echo "[${{WAVE_ID}}] SUT TLS daemons ready: h2=https://${{SUT_BIND_IP}}:${{SUT_PORT}} (pid=$(cat "${{H2_PID_FILE}}")) mcp=https://${{SUT_BIND_IP}}:${{MCP_PORT}} (proxy_pid=$(cat "${{MCP_TLS_PID_FILE}}"), gw_pid=$(cat "${{MCP_PID_FILE}}"))" >> "${{ARTIFACTS_DIR}}/raw/sut_lifecycle.log"
      return 0
    fi
    sleep 1
  done
  echo "[${{WAVE_ID}}] FATAL: SUT daemons failed TLS readiness (h2=${{H2_READY}}, mcp=${{MCP_READY}})" >&2
  tail -n 25 "${{ARTIFACTS_DIR}}/raw/h2_torture_origin.err.log" "${{ARTIFACTS_DIR}}/raw/mcp_rust_server.err.log" "${{ARTIFACTS_DIR}}/raw/mcp_tls_proxy.err.log" >&2 || true
  _stop_pid_file "${{MCP_TLS_PID_FILE}}"
  _stop_pid_file "${{MCP_PID_FILE}}"
  _stop_pid_file "${{H2_PID_FILE}}"
  return 1
}}

_stop_pid_file() {{
  local pf="$1"
  if [[ -f "${{pf}}" ]]; then
    local pid
    pid="$(cat "${{pf}}")"
    if kill -0 "${{pid}}" 2>/dev/null; then
      kill -TERM "${{pid}}" || true
      for _i in $(seq 1 15); do
        kill -0 "${{pid}}" 2>/dev/null || break
        sleep 1
      done
      kill -KILL "${{pid}}" 2>/dev/null || true
    fi
    rm -f "${{pf}}"
  fi
}}

stop_sut_daemon() {{
  _stop_pid_file "${{MCP_TLS_PID_FILE}}"
  _stop_pid_file "${{MCP_PID_FILE}}"
  _stop_pid_file "${{H2_PID_FILE}}"
  rm -f "${{TOKEN_FILE}}" "${{TLS_DIR}}/sut_ca.key" "${{TLS_DIR}}/sut_key.pem"
  NIC="$(detect_primary_nic || true)"
  if [[ -n "${{NIC}}" ]]; then
    ip -s -j link show dev "${{NIC}}" > "${{ARTIFACTS_DIR}}/raw/nic_stats_after.json" || true
  fi
  echo "[${{WAVE_ID}}] SUT daemons stopped cleanly" >> "${{ARTIFACTS_DIR}}/raw/sut_lifecycle.log"
  emit_sha256_manifest
}}

case "${{SUT_PHASE}}" in
  start)
    start_sut_daemon
    ;;
  stop)
    stop_sut_daemon
    ;;
  *)
    echo "Unknown SUT_PHASE: ${{SUT_PHASE}}" >&2
    exit 2
    ;;
esac
"""
    )


def render_two_vm_loadgen_script(wave_id: str, sut_arch: str, run_id: str) -> str:
    """Render Load-Gen script with dynamic NIC detection, SUT-filtered `tc prio`, TLS CA verification, and CSPRNG auth."""
    return (
        _common_lssd_mount_prelude()
        + _debian13_rustup_bootstrap_snippet(install_bolt=False, toolchains=("1.99.1",))
        + f"""
RUN_ID={shlex.quote(run_id)}
WAVE_ID={shlex.quote(wave_id)}
SUT_INTERNAL_IP="${{SUT_INTERNAL_IP:?SUT_INTERNAL_IP must be injected by orchestrator}}"
SUT_PORT="${{SUT_PORT:-18080}}"
MCP_PORT="${{MCP_PORT:-18081}}"
SUT_CA_PEM_PATH="${{SUT_CA_PEM_PATH:-/var/tmp/athena_sut_ca.pem}}"
TOKEN_FILE="/var/tmp/.athena_l03_token"

if [[ -z "${{ATHENA_L03_AUTH_TOKEN:-}}" && -f "${{TOKEN_FILE}}" ]]; then
  chmod 0600 "${{TOKEN_FILE}}"
  ATHENA_L03_AUTH_TOKEN="$(tr -d '\\r\\n' < "${{TOKEN_FILE}}")"
fi
MCP_AUTH_TOKEN="${{ATHENA_L03_AUTH_TOKEN:?FATAL: ATHENA_L03_AUTH_TOKEN must be set (fail-closed)}}"
[[ -s "${{SUT_CA_PEM_PATH}}" ]] || {{ echo "FATAL: missing or empty SUT_CA_PEM_PATH ${{SUT_CA_PEM_PATH}}" >&2; exit 1; }}

bootstrap_debian13_rust_env
sudo apt-get install -y --no-install-recommends iputils-ping
export RUSTUP_TOOLCHAIN="1.99.1"
cargo fetch --locked --manifest-path "${{REPO_DIR}}/Cargo.toml"
PYTHONPATH="${{REPO_DIR}}" python3 -c "from cloud_experiments.cloud_suites_v5 import ensure_service_probe_bin; print(ensure_service_probe_bin())"

NIC="$(ip -o route get "${{SUT_INTERNAL_IP}}" | awk '{{for(i=1;i<=NF;i++) if($i=="dev"){{print $(i+1); exit}}}}')"
if [[ -z "${{NIC}}" ]]; then
  NIC="$(ip -o -4 route show to default | awk '{{for(i=1;i<=NF;i++) if($i=="dev"){{print $(i+1); exit}}}}')"
fi
[[ -n "${{NIC}}" ]] || {{ echo "FATAL: unable to detect route NIC to ${{SUT_INTERNAL_IP}}" >&2; exit 1; }}

cleanup_network_emulation() {{
  sudo tc qdisc del dev "${{NIC}}" root 2>/dev/null || true
  sudo ethtool -K "${{NIC}}" tso on gso on 2>/dev/null || true
  sudo ip netns del athena_he_client 2>/dev/null || true
  sudo ip netns del athena_he_server 2>/dev/null || true
  rm -f "${{TOKEN_FILE}}"
}}
trap cleanup_network_emulation EXIT

# Fail-closed TLS readiness check for BOTH SUT h2_torture_origin and TLS-fronted mcp_sdk/rust
SUT_REACHABLE=0
for _i in $(seq 1 45); do
  if python3 -c "import socket,ssl; ctx=ssl.create_default_context(cafile='${{SUT_CA_PEM_PATH}}'); s1=socket.create_connection(('${{SUT_INTERNAL_IP}}', int('${{SUT_PORT}}')), 2); t1=ctx.wrap_socket(s1, server_hostname='origin.athena.test'); t1.close(); s2=socket.create_connection(('${{SUT_INTERNAL_IP}}', int('${{MCP_PORT}}')), 2); t2=ctx.wrap_socket(s2, server_hostname='${{SUT_INTERNAL_IP}}'); t2.close()" 2>/dev/null; then
    SUT_REACHABLE=1
    break
  fi
  sleep 1
done
[[ "${{SUT_REACHABLE}}" -eq 1 ]] || {{
  echo "FATAL: SUT TLS ${{SUT_INTERNAL_IP}}:${{SUT_PORT}} / :${{MCP_PORT}} unreachable or CA mismatch from Load-Gen" >&2
  exit 1
}}

# Disable TSO/GSO offloads so TBF never drops 64KiB super-packets; every burst >= 256kb
sudo ethtool -K "${{NIC}}" tso off gso off

WAN_PROFILES=(
  "wan_1ms|delay 1ms 0.2ms loss gemodel 0.01% 50% 0% 0%|rate 10gbit burst 1mb latency 20ms"
  "wan_60ms|delay 60ms 5ms distribution normal loss gemodel 0.5% 25% 15% 0.1%|rate 500mbit burst 512kb latency 120ms"
  "wan_180ms|delay 180ms 18ms distribution normal loss gemodel 2.0% 20% 25% 0.2%|rate 100mbit burst 256kb latency 400ms"
)

setup_happy_eyeballs_netns() {{
  sudo ip netns del athena_he_client 2>/dev/null || true
  sudo ip netns del athena_he_server 2>/dev/null || true
  sudo ip netns add athena_he_client
  sudo ip netns add athena_he_server
  sudo ip link add veth_he_c type veth peer name veth_he_s
  sudo ip link set veth_he_c netns athena_he_client
  sudo ip link set veth_he_s netns athena_he_server
  sudo ip -n athena_he_client link set lo up
  sudo ip -n athena_he_server link set lo up
  sudo ip -n athena_he_client link set veth_he_c up
  sudo ip -n athena_he_server link set veth_he_s up
  sudo ip -n athena_he_client addr add 198.18.0.2/24 dev veth_he_c
  sudo ip -n athena_he_client addr add fd00:72:4845::2/64 dev veth_he_c nodad
  sudo ip -n athena_he_server addr add 198.18.0.1/24 dev veth_he_s
  sudo ip -n athena_he_server addr add fd00:72:4845::1/64 dev veth_he_s nodad
  sudo ip netns exec athena_he_client ping -c 1 -W 2 198.18.0.1 > "${{ARTIFACTS_DIR}}/raw/he_v4_ping.txt"
  sudo ip netns exec athena_he_client ping -6 -c 1 -W 2 fd00:72:4845::1 > "${{ARTIFACTS_DIR}}/raw/he_v6_ping.txt"
}}

cat > "${{ARTIFACTS_DIR}}/raw/${{WAVE_ID}}_loadgen_plan.json" <<EOF
{{
  "run_id": "${{RUN_ID}}",
  "wave_id": "${{WAVE_ID}}",
  "role": "loadgen",
  "sut_arch": "{sut_arch}",
  "sut_internal_ip": "${{SUT_INTERNAL_IP}}",
  "sut_port": ${{SUT_PORT}},
  "mcp_port": ${{MCP_PORT}},
  "tls_verified": true,
  "nic": "${{NIC}}",
  "tc_filter_scope": "sut_dst_only_prio_band_1_3",
  "tso_gso_disabled": true,
  "min_tbf_burst": "256kb",
  "c2_requests_range": [200000, 1000000],
  "c2_arrival_models": ["hawkes", "poisson"],
  "c7_mcp_concurrency_sweep": [1, 4, 16, 64, 128, 256, 512],
  "netem_profiles_ms": [1, 60, 180],
  "netem_loss_model": "gemodel",
  "netem_shaper": "tbf",
  "tls13_modes": ["cold_handshake", "session_resumed_psk"],
  "dns_saturation": true,
  "dual_stack_netns_happy_eyeballs": true,
  "happy_eyeballs_ula_prefix": "fd00:72:4845::/64"
}}
EOF

setup_happy_eyeballs_netns

[[ -f "${{REPO_DIR}}/cloud_experiments/cloud_suites_v5.py" ]] || {{
  echo "FATAL: missing ${{REPO_DIR}}/cloud_experiments/cloud_suites_v5.py" >&2
  exit 1
}}

ulimit -n 65536 2>/dev/null || true

for entry in "${{WAN_PROFILES[@]}}"; do
  IFS='|' read -r prof_name netem_args tbf_args <<< "${{entry}}"
  sudo tc qdisc del dev "${{NIC}}" root 2>/dev/null || true
  # Classful prio root: default traffic (IAP SSH / Cloud NAT) stays unshaped in band 1:1;
  # ONLY packets destined for SUT_INTERNAL_IP/32 enter band 1:3 (netem + tbf).
  sudo tc qdisc add dev "${{NIC}}" root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
  sudo tc qdisc add dev "${{NIC}}" parent 1:3 handle 30: netem ${{netem_args}}
  sudo tc qdisc add dev "${{NIC}}" parent 30:1 handle 31: tbf ${{tbf_args}}
  sudo tc filter add dev "${{NIC}}" protocol ip parent 1:0 prio 1 u32 match ip dst "${{SUT_INTERNAL_IP}}/32" flowid 1:3
  tc -s qdisc show dev "${{NIC}}" > "${{ARTIFACTS_DIR}}/raw/qdisc_${{prof_name}}.txt"
  tc -s filter show dev "${{NIC}}" > "${{ARTIFACTS_DIR}}/raw/filter_${{prof_name}}.txt"
  echo "[${{WAVE_ID}}] profile=${{prof_name}} target=https://${{SUT_INTERNAL_IP}}:${{SUT_PORT}} mcp=https://${{SUT_INTERNAL_IP}}:${{MCP_PORT}}/mcp nic=${{NIC}}" >> "${{ARTIFACTS_DIR}}/raw/loadgen_steps.log"

  PYTHONPATH="${{REPO_DIR}}" \
  ATHENA_L03_AUTH_TOKEN="${{MCP_AUTH_TOKEN}}" \
  SUT_URL="https://${{SUT_INTERNAL_IP}}:${{SUT_PORT}}" \
  SUT_CA_PEM_PATH="${{SUT_CA_PEM_PATH}}" \
  SUT_MCP_URL="https://${{SUT_INTERNAL_IP}}:${{MCP_PORT}}/mcp" \
  WAN_PROFILE="${{prof_name}}" \
    python3 "${{REPO_DIR}}/cloud_experiments/cloud_suites_v5.py" \
      --suite C2 --suite C7 --timeout-s 60 \
      --jsonl-out "${{ARTIFACTS_DIR}}/raw/${{WAVE_ID}}_${{prof_name}}_suites.jsonl"
done

sudo tc qdisc del dev "${{NIC}}" root 2>/dev/null || true
emit_sha256_manifest
"""
    )


def render_w5_visual_cdm_script(run_id: str, formula_count: int = 120) -> str:
    """Render W5 n4-standard-16 real TeX Live XeTeX + Poppler 200-DPI Visual CDM script."""
    if isinstance(formula_count, bool) or not isinstance(formula_count, int) or formula_count <= 0:
        raise SpecValidationError(
            f"W5 formula_count must be a positive integer, got {formula_count!r}"
        )
    return (
        _common_lssd_mount_prelude()
        + f"""
RUN_ID={shlex.quote(run_id)}
FORMULA_COUNT={int(formula_count)}

sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends \\
  texlive-xetex texlive-latex-extra texlive-science lmodern poppler-utils \\
  python3-numpy python3-scipy python3-pil \\
  python3-html5lib python3-regex python3-lxml

xelatex --version | head -n 2 > "${{ARTIFACTS_DIR}}/raw/xelatex_version.txt"
pdftoppm -v 2>&1 | head -n 2 > "${{ARTIFACTS_DIR}}/raw/poppler_version.txt"

cat > "${{ARTIFACTS_DIR}}/raw/w5_cdm_plan.json" <<EOF
{{
  "run_id": "${{RUN_ID}}",
  "wave_id": "W5",
  "machine_type": "n4-standard-16",
  "renderer": "texlive-xetex + lmodern + poppler-utils (pdftoppm -r 200)",
  "dpi": 200,
  "alignment": "per-token RGB Hungarian + 2D affine RANSAC",
  "corpora": ["Wikimedia_MathML", "WebMainBench_Math"],
  "formula_count": ${{FORMULA_COUNT}},
  "contenders": ["athena_core", "clean_html", "trafilatura", "readability", "justext", "resiliparse"],
  "max_not_run_rate": 0.0,
  "gold_reference_self_check_fail_closed": true,
  "candidate_compile_error_score": 0.0,
  "candidate_fail_closed_statuses": ["NOT_RUN", "NON_FINITE"]
}}
EOF

[[ -f "${{REPO_DIR}}/cloud_experiments/oracles_v5.py" ]] || {{
  echo "FATAL: missing ${{REPO_DIR}}/cloud_experiments/oracles_v5.py" >&2
  exit 1
}}

PYTHONPATH="${{REPO_DIR}}" python3 - "${{ARTIFACTS_DIR}}/raw/w5_visual_cdm_results.json" "${{FORMULA_COUNT}}" "${{REPO_DIR}}/cloud_experiments/w5_math_120_corpus.jsonl" <<'__PY_CDM__'
from concurrent.futures import ThreadPoolExecutor
import json, math, numbers, os, shutil, sys
from pathlib import Path
from cloud_experiments.oracles_v5 import MathThreeTierOracle

out_path = Path(sys.argv[1])
try:
    expected_n = int(sys.argv[2])
except (TypeError, ValueError) as exc:
    raise SystemExit(f"Invalid expected_n {{sys.argv[2]!r}}: {{exc}}") from exc
if expected_n <= 0:
    raise SystemExit(f"Visual CDM expected_n must be > 0, got {{expected_n}}")
corpus_path = Path(sys.argv[3])
xel = shutil.which("xelatex")
ppm = shutil.which("pdftoppm")
assert xel and ppm, f"Missing xelatex ({{xel}}) or pdftoppm ({{ppm}})"

oracle = MathThreeTierOracle()
if not corpus_path.is_file():
    raise SystemExit(f"Missing staged 120-formula corpus: {{corpus_path}}")

rows = []
for line_no, raw_line in enumerate(corpus_path.read_text(encoding="utf-8").splitlines(), start=1):
    if not raw_line.strip():
        continue
    try:
        rows.append(json.loads(raw_line))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"Invalid JSON on corpus line {{line_no}}: {{exc}}") from exc
if not rows:
    raise SystemExit("Visual CDM corpus is empty")

ACCEPTED_SUCCESS_STATUSES = frozenset({{"OK", "MEASURED"}})
SIX_CONTENDERS = ("athena_core", "clean_html", "trafilatura", "readability", "justext", "resiliparse")


def _unit_interval_float_or_none(val):
    if val is None or isinstance(val, bool) or not isinstance(val, numbers.Real):
        return None
    try:
        f = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(f) or f < 0.0 or f > 1.0:
        return None
    return 0.0 if f == 0.0 else f


def _validate_optional_str(val, *, field_name, formula_id):
    if val is None:
        return ""
    if not isinstance(val, str):
        raise SystemExit(
            f"Row {{formula_id!r}} field {{field_name!r}} must be str or None, got {{type(val).__name__}}"
        )
    return val


def _sanitize_for_json(obj):
    if obj is None or isinstance(obj, (bool, str, int)):
        return obj
    if isinstance(obj, numbers.Real):
        f = float(obj)
        return f if math.isfinite(f) else f"INVALID_NON_FINITE:{{obj!r}}"
    if isinstance(obj, dict):
        return {{str(k): _sanitize_for_json(v) for k, v in obj.items()}}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_for_json(v) for v in obj]
    return str(obj)


def _sanitize_metric_error(val):
    if isinstance(val, numbers.Real) and not isinstance(val, bool):
        f = float(val)
        if not math.isfinite(f):
            return f"INVALID_NON_FINITE:{{val!r}}"
        return f"INVALID_OUT_OF_RANGE:{{f}}"
    return f"INVALID_METRIC_TYPE:{{type(val).__name__}}:{{val!r}}"


def _validate_oracle_metrics(res, *, allow_none_all):
    if not isinstance(res, dict):
        return False, None, {{"status": "INVALID_RESULT", "cdm_f1": f"INVALID_RESULT:{{type(res).__name__}}"}}
    sanitized = _sanitize_for_json(res)
    issues = []
    cdm_raw = res.get("cdm_f1")
    if cdm_raw is None and allow_none_all:
        cdm_val = None
    else:
        cdm_val = _unit_interval_float_or_none(cdm_raw)
        if cdm_val is None:
            issues.append("cdm_f1")
            sanitized["cdm_f1"] = _sanitize_metric_error(cdm_raw)
        else:
            sanitized["cdm_f1"] = cdm_val
    for m_key in ("precision", "recall"):
        if m_key in res:
            m_raw = res[m_key]
            if m_raw is None and allow_none_all:
                sanitized[m_key] = None
            else:
                m_val = _unit_interval_float_or_none(m_raw)
                if m_val is None:
                    issues.append(m_key)
                    sanitized[m_key] = _sanitize_metric_error(m_raw)
                else:
                    sanitized[m_key] = m_val
    if issues:
        sanitized["metric_validation_errors"] = issues
    return len(issues) == 0, cdm_val, sanitized


corpus_format = None
grouped_formulas = {{}}
for idx, row in enumerate(rows):
    if not isinstance(row, dict):
        raise SystemExit(f"Corpus row {{idx}} must be JSON object, got {{type(row).__name__}}")
    fid = row.get("formula_id")
    if fid is None or isinstance(fid, (bool, dict, list, float)) or (isinstance(fid, str) and not fid.strip()):
        raise SystemExit(f"Corpus row {{idx}} has invalid formula_id: {{fid!r}}")
    fid_key = fid.strip() if isinstance(fid, str) else str(fid)
    if "reference_latex" not in row:
        raise SystemExit(f"Row {{fid_key!r}} missing 'reference_latex'")
    ref_latex = _validate_optional_str(row.get("reference_latex"), field_name="reference_latex", formula_id=fid_key)

    has_wide = "candidates" in row
    has_long = "candidate_latex" in row
    if has_wide and has_long:
        raise SystemExit(f"Row {{fid_key!r}} has both 'candidates' and 'candidate_latex'")
    if not has_wide and not has_long:
        raise SystemExit(f"Row {{fid_key!r}} missing 'candidates' map and 'candidate_latex'")

    row_fmt = "wide" if has_wide else "long"
    if corpus_format is None:
        corpus_format = row_fmt
    elif corpus_format != row_fmt:
        raise SystemExit(f"Row {{fid_key!r}} mixes {{row_fmt}} format with earlier {{corpus_format}} format")

    if row_fmt == "wide":
        if fid_key in grouped_formulas:
            raise SystemExit(f"Duplicate formula_id {{fid_key!r}} in wide-format corpus")
        cand_map = row["candidates"]
        if not isinstance(cand_map, dict):
            raise SystemExit(f"Row {{fid_key!r}} has non-dict 'candidates'")
        validated_cands = {{}}
        for raw_cid, raw_cand in cand_map.items():
            if not isinstance(raw_cid, str) or not raw_cid.strip():
                raise SystemExit(f"Row {{fid_key!r}} has invalid contender key {{raw_cid!r}}")
            cid_norm = raw_cid.strip()
            if cid_norm in validated_cands:
                raise SystemExit(f"Row {{fid_key!r}} has duplicate contender key {{cid_norm!r}}")
            validated_cands[cid_norm] = _validate_optional_str(
                raw_cand, field_name=f"candidates[{{raw_cid}}]", formula_id=fid_key
            )
        missing_wide = [cid for cid in SIX_CONTENDERS if cid not in validated_cands]
        if missing_wide:
            raise SystemExit(
                f"Wide-format row {{fid_key!r}} missing required contenders {{missing_wide}}"
            )
        grouped_formulas[fid_key] = {{
            "formula_id": fid,
            "reference_latex": ref_latex,
            "candidates": {{cid: validated_cands[cid] for cid in SIX_CONTENDERS}},
        }}
    else:
        cid_raw = row.get("contender_id")
        if not isinstance(cid_raw, str) or not cid_raw.strip():
            raise SystemExit(f"Row {{fid_key!r}} missing or invalid 'contender_id': {{cid_raw!r}}")
        cid = cid_raw.strip()
        cand_latex = _validate_optional_str(
            row["candidate_latex"], field_name="candidate_latex", formula_id=fid_key
        )
        if fid_key not in grouped_formulas:
            grouped_formulas[fid_key] = {{
                "formula_id": fid,
                "reference_latex": ref_latex,
                "candidates": {{}},
            }}
        else:
            if grouped_formulas[fid_key]["reference_latex"] != ref_latex:
                raise SystemExit(
                    f"Row {{fid_key!r}} has conflicting reference_latex across long-format rows"
                )
            if cid in grouped_formulas[fid_key]["candidates"]:
                raise SystemExit(
                    f"Duplicate (formula_id={{fid_key!r}}, contender_id={{cid!r}}) in long-format corpus"
                )
        grouped_formulas[fid_key]["candidates"][cid] = cand_latex

if len(grouped_formulas) < expected_n:
    raise SystemExit(f"Expected >= {{expected_n}} distinct formulas, found {{len(grouped_formulas)}}")

selected_formulas = list(grouped_formulas.values())[:expected_n]

observed_cids = []
seen_cids = set()
for f_entry in selected_formulas:
    for cid in f_entry["candidates"].keys():
        if cid not in seen_cids:
            seen_cids.add(cid)
            observed_cids.append(cid)
missing_six = [c for c in SIX_CONTENDERS if c not in seen_cids]
if missing_six or not set(SIX_CONTENDERS).issubset(seen_cids):
    raise SystemExit(f"Corpus missing required contenders from SIX_CONTENDERS: {{missing_six}}")
ordered_cids = list(SIX_CONTENDERS) + [c for c in observed_cids if c not in SIX_CONTENDERS]
for f_entry in selected_formulas:
    missing_cids = [c for c in ordered_cids if c not in f_entry["candidates"]]
    if missing_cids:
        raise SystemExit(
            f"{{corpus_format}}-format formula {{f_entry['formula_id']!r}} missing contenders {{missing_cids}}"
        )

cdm_workers = 1 if len(selected_formulas) <= 10 else min(12, max(4, os.cpu_count() or 4))

def _eval_gold_one(f_entry):
    ref_latex = f_entry["reference_latex"]
    if not ref_latex.strip():
        return f_entry, {{"status": "COMPILE_ERROR", "reason": "empty_reference_latex", "cdm_f1": 0.0}}
    return f_entry, oracle.evaluate_visual_cdm(ref_latex, ref_latex, xelatex_bin=xel, pdftoppm_bin=ppm)

# Phase 1: Fail-closed 120/120 gold reference_latex self-check
gold_results = []
gold_not_run = 0
gold_compile_errors = 0
gold_invalid_metrics = 0
gold_non_ok = 0
if cdm_workers > 1:
    with ThreadPoolExecutor(max_workers=cdm_workers) as pool:
        gold_pairs = list(pool.map(_eval_gold_one, selected_formulas))
else:
    gold_pairs = [_eval_gold_one(x) for x in selected_formulas]
for f_entry, res in gold_pairs:
    status = res.get("status") if isinstance(res, dict) else "INVALID_RESULT"
    metrics_ok, cdm_val, clean_res = _validate_oracle_metrics(
        res, allow_none_all=(status in ("NOT_RUN", "COMPILE_ERROR"))
    )
    if status == "NOT_RUN":
        gold_not_run += 1
    if status == "COMPILE_ERROR":
        gold_compile_errors += 1
    if not metrics_ok:
        gold_invalid_metrics += 1
    if (not metrics_ok) or (status not in ACCEPTED_SUCCESS_STATUSES) or (cdm_val is None) or (cdm_val < 0.99):
        gold_non_ok += 1
    gold_results.append({{
        **clean_res,
        "formula_id": f_entry["formula_id"],
    }})

gold_summary = {{
    "formula_count": len(gold_results),
    "passed_count": len(gold_results) - gold_non_ok,
    "not_run_count": gold_not_run,
    "compile_error_count": gold_compile_errors,
    "invalid_metric_count": gold_invalid_metrics,
    "non_ok_count": gold_non_ok,
    "not_run_rate": gold_not_run / max(1, len(gold_results)),
    "non_ok_rate": gold_non_ok / max(1, len(gold_results)),
    "results": gold_results,
}}

if gold_non_ok != 0:
    out_path.write_text(
        json.dumps(
            {{
                "formula_count": len(gold_results),
                "corpus_format": corpus_format,
                "gold_self_check": gold_summary,
                "candidate_evaluation": None,
                "not_run_count": gold_not_run,
                "compile_error_count": gold_compile_errors,
                "non_finite_count": gold_invalid_metrics,
                "not_run_rate": gold_not_run / max(1, len(gold_results)),
            }},
            indent=2,
            allow_nan=False,
        ),
        encoding="utf-8",
    )
    first_fail = next(
        (
            g
            for g in gold_results
            if (g.get("status") not in ACCEPTED_SUCCESS_STATUSES)
            or (not isinstance(g.get("cdm_f1"), (int, float)))
            or (g.get("cdm_f1") < 0.99)
        ),
        None,
    )
    print(f"W5_FIRST_GOLD_FAILURE={{first_fail!r}}", file=sys.stderr)
    raise SystemExit(
        f"Visual CDM gold reference_latex self-check fail-closed invariant violated: non_ok={{gold_non_ok}} (not_run={{gold_not_run}}, compile_errors={{gold_compile_errors}}, invalid_metrics={{gold_invalid_metrics}})"
    )

# Phase 2: Honest 6-contender candidate evaluation (COMPILE_ERROR -> 0.0; only NOT_RUN or non-finite/out-of-bounds fails wave)
candidate_results = []
candidate_not_run = 0
candidate_compile_errors = 0
candidate_non_finite = 0
candidate_fatal = 0
per_contender_scores = {{cid: [] for cid in ordered_cids}}
per_contender_counts = {{
    cid: {{"measured": 0, "compile_error": 0, "not_run": 0, "non_finite": 0}}
    for cid in ordered_cids
}}

def _eval_cand_one(task):
    f_entry, cid, cand_latex = task
    if not cand_latex.strip():
        return f_entry, cid, {{"status": "COMPILE_ERROR", "reason": "empty_candidate_latex", "cdm_f1": 0.0}}
    return f_entry, cid, oracle.evaluate_visual_cdm(
        cand_latex, f_entry["reference_latex"], xelatex_bin=xel, pdftoppm_bin=ppm
    )

cand_tasks = [
    (f_entry, cid, f_entry["candidates"][cid])
    for f_entry in selected_formulas
    for cid in ordered_cids
]
print(
    f"W5_PHASE1_DONE passed={{len(gold_results) - gold_non_ok}}/{{len(gold_results)}} workers={{cdm_workers}}",
    file=sys.stderr,
    flush=True,
)
if cdm_workers > 1:
    with ThreadPoolExecutor(max_workers=cdm_workers) as pool:
        cand_futs = [pool.submit(_eval_cand_one, t) for t in cand_tasks]
        cand_pairs = []
        total_cand = len(cand_futs)
        for idx_c, fut in enumerate(cand_futs, 1):
            cand_pairs.append(fut.result())
            if idx_c % 100 == 0 or idx_c == total_cand:
                print(f"W5_PHASE2_PROGRESS done={{idx_c}}/{{total_cand}}", file=sys.stderr, flush=True)
else:
    cand_pairs = [_eval_cand_one(t) for t in cand_tasks]
for f_entry, cid, res in cand_pairs:
    if True:
        status = res.get("status") if isinstance(res, dict) else "INVALID_RESULT"
        if status == "NOT_RUN":
            candidate_not_run += 1
            candidate_fatal += 1
            per_contender_counts[cid]["not_run"] += 1
            metrics_ok, _, clean_res = _validate_oracle_metrics(res, allow_none_all=True)
            if not metrics_ok:
                candidate_non_finite += 1
                per_contender_counts[cid]["non_finite"] += 1
            else:
                clean_res["cdm_f1"] = None
        elif status == "COMPILE_ERROR":
            candidate_compile_errors += 1
            per_contender_counts[cid]["compile_error"] += 1
            metrics_ok, _, clean_res = _validate_oracle_metrics(res, allow_none_all=True)
            if not metrics_ok:
                candidate_non_finite += 1
                candidate_fatal += 1
                per_contender_counts[cid]["non_finite"] += 1
            else:
                clean_res["cdm_f1"] = 0.0
                per_contender_scores[cid].append(0.0)
        elif status in ACCEPTED_SUCCESS_STATUSES:
            metrics_ok, cdm_val, clean_res = _validate_oracle_metrics(res, allow_none_all=False)
            if (not metrics_ok) or (cdm_val is None):
                candidate_non_finite += 1
                candidate_fatal += 1
                per_contender_counts[cid]["non_finite"] += 1
            else:
                per_contender_counts[cid]["measured"] += 1
                per_contender_scores[cid].append(cdm_val)
        else:
            candidate_fatal += 1
            metrics_ok, _, clean_res = _validate_oracle_metrics(res, allow_none_all=False)
            if not metrics_ok:
                candidate_non_finite += 1
                per_contender_counts[cid]["non_finite"] += 1
        candidate_results.append({{**clean_res, "formula_id": f_entry["formula_id"], "contender_id": cid}})

by_contender = {{
    cid: {{
        "formula_count": len(selected_formulas),
        "measured_count": per_contender_counts[cid]["measured"],
        "compile_error_count": per_contender_counts[cid]["compile_error"],
        "not_run_count": per_contender_counts[cid]["not_run"],
        "non_finite_count": per_contender_counts[cid]["non_finite"],
        "mean_cdm_f1": (sum(scores) / len(scores)) if scores else 0.0,
    }}
    for cid, scores in per_contender_scores.items()
}}
summary = {{
    "formula_count": len(gold_results),
    "corpus_format": corpus_format,
    "gold_self_check": gold_summary,
    "candidate_evaluation": {{
        "contenders": list(by_contender.keys()),
        "total_evaluations": len(candidate_results),
        "not_run_count": candidate_not_run,
        "compile_error_count": candidate_compile_errors,
        "non_finite_count": candidate_non_finite,
        "fatal_count": candidate_fatal,
        "not_run_rate": candidate_not_run / max(1, len(candidate_results)),
        "by_contender": by_contender,
        "results": candidate_results,
    }},
    "not_run_count": gold_not_run + candidate_not_run,
    "compile_error_count": candidate_compile_errors,
    "non_finite_count": gold_invalid_metrics + candidate_non_finite,
    "not_run_rate": (gold_not_run + candidate_not_run) / max(1, len(gold_results) + len(candidate_results)),
}}
out_path.write_text(json.dumps(summary, indent=2, allow_nan=False), encoding="utf-8")
if candidate_fatal != 0:
    raise SystemExit(f"Visual CDM candidate fail-closed invariant violated: fatal={{candidate_fatal}} (not_run={{candidate_not_run}}, non_finite={{candidate_non_finite}})")
__PY_CDM__

"""
        + r"""PYTHONPATH="${REPO_DIR}" python3 - "${ARTIFACTS_DIR}/raw/w5_f_oracles_01_validation.json" "${REPO_DIR}" "${ARTIFACTS_DIR}/raw/src_immutability_receipt.json" <<'__PY_W5_SEC__'
import datetime as dt, hashlib, json, os, shutil, socket, subprocess, sys, tempfile
from pathlib import Path
from cloud_experiments.oracles_v5 import MathThreeTierOracle

out_path = Path(sys.argv[1])
repo_root = Path(sys.argv[2])
prov_receipt_out = Path(sys.argv[3])

prov_path = repo_root / ".athena_repo_provenance.json"
assert prov_path.is_file(), f"Missing provenance manifest: {prov_path}"
prov = json.loads(prov_path.read_text(encoding="utf-8"))
expected_src = prov.get("src_sha256", {})
assert expected_src, "Empty src_sha256 in provenance manifest"
actual_src = {}
for fp in sorted((repo_root / "src").rglob("*")):
    if fp.is_file():
        actual_src[fp.relative_to(repo_root).as_posix()] = hashlib.sha256(fp.read_bytes()).hexdigest()
assert actual_src == expected_src, f"Phase-A src/ mismatch! diff_keys={set(actual_src)^set(expected_src)}"
prov_receipt_out.write_text(json.dumps({
    "wave_id": "W5",
    "git_sha": prov["git_sha"],
    "git_branch": prov["git_branch"],
    "phase_a_sha": prov["phase_a_sha"],
    "src_file_count": len(actual_src),
    "src_matches_phase_a_61a9cad": True,
    "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
}, indent=2, sort_keys=True), encoding="utf-8")

xel = shutil.which("xelatex") or shutil.which("pdflatex")
ppm = shutil.which("pdftoppm")
pt = shutil.which("pdftotext")
assert xel and ppm and pt, f"Missing xelatex ({xel}), pdftoppm ({ppm}), or pdftotext ({pt})"

kpse_in = subprocess.run(["kpsewhich", "-var-value=openin_any"], capture_output=True, text=True, check=False)
kpse_out = subprocess.run(["kpsewhich", "-var-value=openout_any"], capture_output=True, text=True, check=False)

hostname_txt = Path("/etc/hostname").read_text(encoding="utf-8").strip() if Path("/etc/hostname").is_file() else socket.gethostname()
probe_tex = (
    "\\documentclass[preview,border=2pt]{standalone}\n"
    "\\begin{document}\n"
    "\\input{/etc/hostname}\n"
    "\\end{document}\n"
)

def _norm_dashes(s: str) -> str:
    for code in (0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212):
        s = s.replace(chr(code), "-")
    return s

def _run_probe(extra_env: dict[str, str] | None) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="athena_w5_sec_") as td:
        td_p = Path(td)
        (td_p / "probe.tex").write_text(probe_tex, encoding="utf-8")
        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)
        proc = subprocess.run(
            [xel, "-no-shell-escape", "-halt-on-error", "-interaction=nonstopmode", "probe.tex"],
            cwd=str(td_p), env=env, capture_output=True, text=True, timeout=15.0, check=False,
        )
        pdf_p = td_p / "probe.pdf"
        log_p = td_p / "probe.log"
        log_txt = log_p.read_text(encoding="utf-8", errors="replace") if log_p.is_file() else ""
        combined_diag = log_txt + "\n" + (proc.stdout or "") + "\n" + (proc.stderr or "")
        diag_lower = combined_diag.lower()
        restricted = any(tok in diag_lower for tok in ("openin_any", "not reading from", "forbidden", "not writing"))
        pdf_text = ""
        leaked = False
        if pdf_p.is_file() and hostname_txt:
            txt_r = subprocess.run([pt, str(pdf_p), "-"], capture_output=True, text=True, check=False)
            pdf_text = _norm_dashes(txt_r.stdout).strip()
            leaked = _norm_dashes(hostname_txt) in pdf_text
        return {
            "returncode": proc.returncode,
            "pdf_created": pdf_p.is_file(),
            "hostname_leaked_to_pdf": leaked,
            "pdftotext_excerpt": pdf_text[:200],
            "openin_restricted_in_log": restricted,
            "openin_restricted_in_diag": restricted,
            "stderr_excerpt": (proc.stderr or "").strip()[:500],
            "log_excerpt": log_txt.strip()[-500:],
        }

plain_res = _run_probe(None)
hardened_res = _run_probe({"openin_any": "p", "openout_any": "p", "shell_escape": "f"})
oracle_res = MathThreeTierOracle().evaluate_visual_cdm(r"\input{/etc/hostname}", "x + 1", xelatex_bin=xel, pdftoppm_bin=ppm)
oracle_blocked = isinstance(oracle_res, dict) and oracle_res.get("status") == "UNSAFE_TEX_MACRO"

report = {
    "kpsewhich_openin_any": kpse_in.stdout.strip(),
    "kpsewhich_openout_any": kpse_out.stdout.strip(),
    "plain_xelatex_no_shell_escape": plain_res,
    "hardened_xelatex_openin_p_openout_p": hardened_res,
    "oracle_v5_unsafe_tex_check": oracle_res,
    "oracle_blocked_input_hostname": oracle_blocked,
}
out_path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
if (
    kpse_in.stdout.strip() != "a"
    or not (plain_res["pdf_created"] and plain_res["hostname_leaked_to_pdf"])
    or hardened_res["pdf_created"]
    or hardened_res["returncode"] == 0
    or hardened_res["hostname_leaked_to_pdf"]
    or not hardened_res["openin_restricted_in_diag"]
    or not oracle_blocked
):
    raise SystemExit(f"W5 F-ORACLES-01 validation failed: {report}")
__PY_W5_SEC__

emit_sha256_manifest
"""
    )

# ---------------------------------------------------------------------------
# Default Wave Plan Factory (W1 - W6)
# ---------------------------------------------------------------------------


def render_w6_verification_script(run_id: str, soak_timeout_s: int = 1800) -> str:
    """Render W6 c4-standard-16-lssd Linux hardware verification script (g19_11, mode_b_pool cpu.max, mode_a_mem smaps_rollup, C9 + cgroups v2 soak)."""
    quoted_run = shlex.quote(run_id)
    per_cell_s = compute_per_cell_soak_timeout_s(soak_timeout_s, 2)
    return (
        _common_lssd_mount_prelude()
        + _debian13_rustup_bootstrap_snippet(install_bolt=False, toolchains=("1.99.1", "1.100.0"))
        + f"""
RUN_ID={quoted_run}
WAVE_ID="W6"
SOAK_TIMEOUT_S={int(soak_timeout_s)}
PER_CELL_SOAK_TIMEOUT_S={int(per_cell_s)}
REAL_BENCH_URL={shlex.quote(REAL_BENCH_URL)}

mount_lssd
bootstrap_debian13_rust_env
sudo apt-get install -y --no-install-recommends python3-venv python3-brotli python3-zstandard
W6_C9_VENV="/mnt/lssd/w6_c9_venv"
rm -rf "${{W6_C9_VENV}}"
python3 -m venv "${{W6_C9_VENV}}"
"${{W6_C9_VENV}}/bin/python" -m pip install --disable-pip-version-check --no-input --no-cache-dir \
  brotli==1.2.1 zstandard==0.25.0

WORK_SRC="/mnt/lssd/athena"
if [[ -d "${{REPO_DIR}}" && ! -d "${{WORK_SRC}}" ]]; then
  mkdir -p "${{WORK_SRC}}"
  cp -a "${{REPO_DIR}}/." "${{WORK_SRC}}/"
fi
[[ -f "${{WORK_SRC}}/Cargo.toml" ]] || {{ echo "FATAL: missing ${{WORK_SRC}}/Cargo.toml" >&2; exit 1; }}
CLOUDBENCH_MANIFEST="${{WORK_SRC}}/cloud_experiments/athena_cloudbench/Cargo.toml"
[[ -f "${{CLOUDBENCH_MANIFEST}}" ]] || {{ echo "FATAL: missing ${{CLOUDBENCH_MANIFEST}}" >&2; exit 1; }}
[[ -f "${{WORK_SRC}}/cloud_experiments/legal_acq_c9.py" ]] || {{ echo "FATAL: missing legal_acq_c9.py" >&2; exit 1; }}

rm -rf /mnt/lssd/athena_lexbor_w6
bash "${{WORK_SRC}}/cloud_experiments/lexbor/build_and_smoke.sh" /mnt/lssd/athena_lexbor_w6
LEXBOR_LIB_DIR="/mnt/lssd/athena_lexbor_w6/install-none/lib"
if [[ ! -f "${{LEXBOR_LIB_DIR}}/liblexbor_static.a" && -f "/mnt/lssd/athena_lexbor_w6/install-none/lib64/liblexbor_static.a" ]]; then
  LEXBOR_LIB_DIR="/mnt/lssd/athena_lexbor_w6/install-none/lib64"
fi
export ATHENA_LEXBOR_LIB_DIR="${{LEXBOR_LIB_DIR}}"
export ATHENA_LEXBOR_INCLUDE_DIR="/mnt/lssd/athena_lexbor_w6/install-none/include"
export ATHENA_LEXBOR_ARCHIVE="/mnt/lssd/athena_lexbor_w6/lexbor-2ae88a1c6b5261830eff73ee12bb3cdf805f3cfe.zip"

# 1. Verify g19_11 under Rust 1.100.0 with CARGO_TARGET_DIR=test_target_new
RUSTUP_TOOLCHAIN="1.100.0" cargo fetch --locked --manifest-path "${{CLOUDBENCH_MANIFEST}}"
CARGO_TARGET_DIR="/mnt/lssd/test_target_new" \
RUSTUP_TOOLCHAIN="1.100.0" \
  cargo test --manifest-path "${{CLOUDBENCH_MANIFEST}}" --locked --offline \
    --test micro_defects_g19 g19_11 \
    > "${{ARTIFACTS_DIR}}/raw/w6_g19_11_rust_1_100.log" 2>&1

# 2. Build mode_a_mem & mode_b_pool (engine feature) under pinned Rust 1.99.1
export RUSTUP_TOOLCHAIN="1.99.1"
W6_TARGET_DIR="/mnt/lssd/w6_target"
cargo build --manifest-path "${{CLOUDBENCH_MANIFEST}}" --locked --release \
  --features engine --bin mode_a_mem --bin mode_b_pool --target-dir "${{W6_TARGET_DIR}}"
MODE_A_MEM_BIN="${{W6_TARGET_DIR}}/release/mode_a_mem"
MODE_B_POOL_BIN="${{W6_TARGET_DIR}}/release/mode_b_pool"

# 0b. Emit verified Phase-A src/ immutability receipt
python3 - "${{WORK_SRC}}" "${{ARTIFACTS_DIR}}/raw/src_immutability_receipt.json" <<'__PY_W6_PROV__'
import datetime as dt, hashlib, json, sys
from pathlib import Path
repo_root = Path(sys.argv[1])
out_path = Path(sys.argv[2])
prov_path = repo_root / ".athena_repo_provenance.json"
assert prov_path.is_file(), f"Missing provenance manifest: {{prov_path}}"
prov = json.loads(prov_path.read_text(encoding="utf-8"))
expected_src = prov.get("src_sha256", {{}})
assert expected_src, "Empty src_sha256 in provenance manifest"
actual_src = {{}}
for fp in sorted((repo_root / "src").rglob("*")):
    if fp.is_file():
        actual_src[fp.relative_to(repo_root).as_posix()] = hashlib.sha256(fp.read_bytes()).hexdigest()
assert actual_src == expected_src, "Phase-A src/ mismatch!"
out_path.write_text(json.dumps({{
    "wave_id": "W6",
    "git_sha": prov["git_sha"],
    "git_branch": prov["git_branch"],
    "phase_a_sha": prov["phase_a_sha"],
    "src_file_count": len(actual_src),
    "src_matches_phase_a_61a9cad": True,
    "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
}}, indent=2, sort_keys=True), encoding="utf-8")
__PY_W6_PROV__

# 2b. Stage real Wikipedia cohort (5 articles >= 200 KiB each, zero toy 141B fallback) & WARC frame streams
W6_CORPUS_DIR="/mnt/lssd/w6_corpora"
rm -rf "${{W6_CORPUS_DIR}}"
mkdir -p "${{W6_CORPUS_DIR}}"
python3 - "${{W6_CORPUS_DIR}}" "${{ARTIFACTS_DIR}}/raw/w6_corpus_manifest.json" "/mnt/lssd/w6_cpu_frames.bin" "/mnt/lssd/w6_soak_frames.bin" <<'__PY_W6_CORPUS__'
import hashlib, json, struct, subprocess, sys
from pathlib import Path

cdir = Path(sys.argv[1])
manifest_out = Path(sys.argv[2])
cpu_frames_out = Path(sys.argv[3])
soak_frames_out = Path(sys.argv[4])

articles = [
    ("wiki_en_html", "https://en.wikipedia.org/wiki/HTML"),
    ("wiki_en_rust", "https://en.wikipedia.org/wiki/Rust_(programming_language)"),
    ("wiki_en_us", "https://en.wikipedia.org/wiki/United_States"),
    ("wiki_en_pop_table", "https://en.wikipedia.org/wiki/List_of_countries_and_dependencies_by_population"),
    ("wiki_vi_vietnam", "https://en.wikipedia.org/wiki/Vietnam"),
]
ua = "AthenaCloudBenchV5/1.0 (+https://github.com/thanhmuefatty07/Athena; research)"
docs = []
manifest_docs = []
for doc_id, url in articles:
    dst = cdir / f"{{doc_id}}.html"
    subprocess.run(
        ["curl", "-fsSL", "--retry", "4", "--retry-delay", "2", "--connect-timeout", "15", "--max-time", "60", "-A", ua, url, "-o", str(dst)],
        check=True,
    )
    raw = dst.read_bytes()
    assert len(raw) >= 200_000, f"Downloaded {{doc_id}} too small ({{len(raw)}} B < 200,000 B)"
    docs.append((doc_id, url.encode("utf-8"), raw))
    manifest_docs.append({{
        "doc_id": doc_id,
        "url": url,
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "path": str(dst),
    }})

hdr = b"HTTP/1.1 200 OK" + bytes([13, 10]) + b"Content-Type: text/html; charset=utf-8" + bytes([13, 10, 13, 10])
def _write_frames(out_p: Path, count: int) -> int:
    total_html = 0
    with out_p.open("wb") as f:
        for i in range(count):
            _, uri_b, body_b = docs[i % len(docs)]
            inner = struct.pack(">I", len(uri_b)) + uri_b + struct.pack(">I", len(hdr)) + hdr + struct.pack(">I", len(body_b)) + body_b
            f.write(struct.pack(">I", len(inner)) + inner)
            total_html += len(body_b)
    return total_html

cpu_html_bytes = _write_frames(cpu_frames_out, 120)
soak_html_bytes = _write_frames(soak_frames_out, 600)
manifest_out.write_text(json.dumps({{
    "docs": manifest_docs,
    "cpu_frames_count": 120,
    "cpu_frames_total_html_bytes": cpu_html_bytes,
    "soak_frames_count": 600,
    "soak_frames_total_html_bytes": soak_html_bytes,
}}, indent=2), encoding="utf-8")
__PY_W6_CORPUS__
BENCH_HTML="${{W6_CORPUS_DIR}}/wiki_en_html.html"

# 3. Verify mode_b_pool --budget-clock thread_cpu under kernel cgroups v2 cpu.max="50000 100000"
sudo systemd-run --scope -p "CPUAccounting=yes" -p "CPUQuota=50%" \
  bash -c 'cg="$(grep "^0::" /proc/self/cgroup | cut -d: -f3-)"; cat "/sys/fs/cgroup${{cg}}/cpu.max"' \
  > "${{ARTIFACTS_DIR}}/raw/w6_cpumax_check.txt"
grep -q "50000 100000" "${{ARTIFACTS_DIR}}/raw/w6_cpumax_check.txt"
sudo systemd-run --scope -p "CPUAccounting=yes" -p "CPUQuota=50%" \
  "${{MODE_B_POOL_BIN}}" --self-test --budget-clock thread_cpu \
  > "${{ARTIFACTS_DIR}}/raw/w6_mode_b_thread_cpu_cpumax_50.json"

python3 - "${{ARTIFACTS_DIR}}/raw/w6_mode_b_thread_cpu_cpumax_50.json" <<'__PY_W6_MB__'
import json, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
assert data.get("schema") == "AthenaCloudBenchModeBPoolSelfTest/2", f"Wrong schema: {{data}}"
assert data.get("status") == "PASS", f"Self-test status != PASS: {{data}}"
s1 = data.get("stream1_accounting", {{}})
s2 = data.get("stream2_accounting", {{}})
recs = data.get("records", [])
assert s1.get("budget_clock") == "thread_cpu", f"Wrong s1 budget_clock: {{s1}}"
assert s2.get("budget_clock") == "thread_cpu", f"Wrong s2 budget_clock: {{s2}}"
assert recs and all(r.get("budget_clock") == "thread_cpu" for r in recs), f"Wrong record budget_clock: {{recs}}"
assert int(s1.get("hard_watchdog_timeouts", -1)) == 1, f"Expected 1 hard watchdog timeout in stream1: {{s1}}"
assert int(s1.get("quarantined_records", -1)) == 1, f"Expected 1 quarantined record in stream1: {{s1}}"
assert int(s2.get("quarantined_records", -1)) == 1, f"Expected 1 quarantined record in stream2: {{s2}}"
assert int(s2.get("soft_budget_exceeded_records", -1)) == 1, f"Expected 1 soft-budget record in stream2: {{s2}}"
__PY_W6_MB__

# 3b. Run real 120-frame Wikipedia mode_b_pool under CPUQuota=50% capturing live cpu.stat & cpu.pressure before scope teardown
sudo systemd-run --scope -p "CPUAccounting=yes" -p "CPUQuota=50%" \
  bash -c 'stat_out="$1"; psi_out="$2"; shift 2; cg="$(grep "^0::" /proc/self/cgroup | cut -d: -f3-)"; rc=0; "$@" || rc=$?; cp "/sys/fs/cgroup${{cg}}/cpu.stat" "$stat_out" 2>/dev/null || true; cp "/sys/fs/cgroup${{cg}}/cpu.pressure" "$psi_out" 2>/dev/null || true; exit "$rc"' _ \
  "${{ARTIFACTS_DIR}}/raw/w6_cpu_stat_after.txt" "${{ARTIFACTS_DIR}}/raw/w6_cpu_pressure_after.txt" \
  "${{MODE_B_POOL_BIN}}" --workers 4 --budget-clock thread_cpu --contender breakthrough \
  --boilerplate-policy main_content_v1 --charset-mode sniffing_enabled --max-input-bytes 8388608 \
  --soft-budget-ms 1000 --watchdog-ms 15000 --frames-in /mnt/lssd/w6_cpu_frames.bin \
  --jsonl-out /dev/null --summary-out "${{ARTIFACTS_DIR}}/raw/w6_cpumax_real_pool.json"

python3 - "${{ARTIFACTS_DIR}}/raw/w6_cpumax_real_pool.json" "${{ARTIFACTS_DIR}}/raw/w6_cpu_stat_after.txt" "${{ARTIFACTS_DIR}}/raw/w6_cpu_pressure_after.txt" <<'__PY_W6_CSTAT__'
import json, sys
from pathlib import Path
pool = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
assert int(pool.get("ok_records", -1)) == 120, f"Expected 120 ok_records: {{pool}}"
assert int(pool.get("quarantined_records", -1)) == 0, f"Unexpected quarantine under thread_cpu: {{pool}}"
cstat = dict(line.split()[:2] for line in Path(sys.argv[2]).read_text(encoding="utf-8").splitlines() if len(line.split()) >= 2)
assert int(cstat.get("nr_throttled", 0)) > 0, f"Expected nr_throttled > 0 under CPUQuota=50%: {{cstat}}"
assert int(cstat.get("throttled_usec", 0)) > 0, f"Expected throttled_usec > 0 under CPUQuota=50%: {{cstat}}"
cpsi = Path(sys.argv[3]).read_text(encoding="utf-8")
assert "some " in cpsi, f"Missing cpu.pressure 'some' line: {{cpsi}}"
__PY_W6_CSTAT__

# 4. Verify --isolate-arms mode_a_mem pre-drop /proc/self/smaps_rollup across all 5 arms on real Wikipedia HTML
"${{MODE_A_MEM_BIN}}" --self-test --isolate-arms \
  --url "${{REAL_BENCH_URL}}" --html-file "${{BENCH_HTML}}" \
  > "${{ARTIFACTS_DIR}}/raw/w6_mode_a_mem_isolated_5arms.json"

python3 - "${{ARTIFACTS_DIR}}/raw/w6_mode_a_mem_isolated_5arms.json" <<'__PY_W6_MAM__'
import json, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
assert data.get("isolate_arms") is True, f"isolate_arms must be True: {{data}}"
assert data.get("arm_isolation") == "process_per_arm", f"arm_isolation mismatch: {{data}}"
assert int(data.get("html_bytes", 0)) >= 200_000, f"Expected real >=200KB HTML payload: {{data.get('html_bytes')}}"
expected_arms = ("legacy_html5ever", "breakthrough_html5ever", "lexbor_pure_minimal", "lexbor_tree_minimal", "lexbor_pure_stage_ir")
arms = data.get("arms", {{}})
for k in expected_arms:
    assert k in arms, f"Missing isolated arm {{k}}"
    during_bytes = int(arms[k].get("os_during", {{}}).get("phys_footprint_bytes", 0))
    assert during_bytes > 0, f"Expected >0 Linux smaps_rollup footprint on {{k}}: {{arms[k]}}"
    if k in ("legacy_html5ever", "breakthrough_html5ever"):
        assert int(arms[k].get("rust_peak_heap_bytes", 0)) >= 100_000, f"Toy rust heap on {{k}}: {{arms[k]}}"
__PY_W6_MAM__

# 5. Execute Suite C9 Legal Acquisition
PYTHONPATH="${{WORK_SRC}}" "${{W6_C9_VENV}}/bin/python" "${{WORK_SRC}}/cloud_experiments/legal_acq_c9.py" \
  --seed 20261124 --out "${{ARTIFACTS_DIR}}/raw/w6_suite_c9.json"
python3 - "${{ARTIFACTS_DIR}}/raw/w6_suite_c9.json" <<'__PY_W6_C9__'
import json, sys
from pathlib import Path
rep = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
assert rep.get("all_passed") is True, f"Suite C9 failed: {{rep}}"
assert int(rep.get("global_ssrf_egress_count", -1)) == 0
assert int(rep.get("global_gated_host_packet_count", -1)) == 0
__PY_W6_C9__

# 6. Execute 128/256 MiB direct kernel cgroup v2 multi-worker Wikipedia soak with memory.events + memory.pressure (PSI) + memory.peak
for mem_mib in 128 256; do
  CG_DIR="/sys/fs/cgroup/athena_w6_soak_${{mem_mib}}_$$"
  MEM_EVENTS_FILE="${{ARTIFACTS_DIR}}/raw/memory_events_w6_${{mem_mib}}m.txt"
  MEM_PSI_FILE="${{ARTIFACTS_DIR}}/raw/memory_pressure_w6_${{mem_mib}}m.txt"
  MEM_PEAK_FILE="${{ARTIFACTS_DIR}}/raw/memory_peak_w6_${{mem_mib}}m.txt"
  SOAK_SUMMARY_FILE="${{ARTIFACTS_DIR}}/raw/soak_w6_${{mem_mib}}m.json"
  rm -f "${{MEM_EVENTS_FILE}}" "${{MEM_PSI_FILE}}" "${{MEM_PEAK_FILE}}" "${{SOAK_SUMMARY_FILE}}"
  if [[ -e "${{CG_DIR}}/cgroup.kill" ]]; then
    echo 1 | sudo tee "${{CG_DIR}}/cgroup.kill" >/dev/null 2>&1 || true
  fi
  sudo rmdir "${{CG_DIR}}" 2>/dev/null || true
  echo "+memory +cpu" | sudo tee /sys/fs/cgroup/cgroup.subtree_control >/dev/null 2>&1 || true
  sudo mkdir -p "${{CG_DIR}}"
  test -f "${{CG_DIR}}/memory.max"
  echo "$((mem_mib * 1024 * 1024))" | sudo tee "${{CG_DIR}}/memory.max" >/dev/null
  echo "0" | sudo tee "${{CG_DIR}}/memory.swap.max" >/dev/null
  if [[ -e "${{CG_DIR}}/memory.oom.group" ]]; then
    echo "0" | sudo tee "${{CG_DIR}}/memory.oom.group" >/dev/null || true
  fi

  cell_rc=0
  sudo timeout --kill-after=15 "${{PER_CELL_SOAK_TIMEOUT_S}}" \
    bash -c 'echo $$ > "$1/cgroup.procs" && shift && exec "$@"' _ "${{CG_DIR}}" \
    "${{MODE_B_POOL_BIN}}" --workers 4 --contender breakthrough \
    --boilerplate-policy main_content_v1 --charset-mode sniffing_enabled \
    --max-input-bytes 8388608 --budget-clock thread_cpu \
    --soft-budget-ms 5000 --watchdog-ms 30000 \
    --frames-in /mnt/lssd/w6_soak_frames.bin --jsonl-out /dev/null \
    --summary-out "${{SOAK_SUMMARY_FILE}}" || cell_rc=$?

  if [[ -e "${{CG_DIR}}/cgroup.kill" ]]; then
    echo 1 | sudo tee "${{CG_DIR}}/cgroup.kill" >/dev/null 2>&1 || true
  fi
  sudo cat "${{CG_DIR}}/memory.events" > "${{MEM_EVENTS_FILE}}" 2>/dev/null || true
  sudo cat "${{CG_DIR}}/memory.pressure" > "${{MEM_PSI_FILE}}" 2>/dev/null || true
  sudo cat "${{CG_DIR}}/memory.peak" > "${{MEM_PEAK_FILE}}" 2>/dev/null || true
  sleep 0.2
  sudo rmdir "${{CG_DIR}}" 2>/dev/null || true

  CGROUP_MEM_EVENTS="$(cat "${{MEM_EVENTS_FILE}}" 2>/dev/null || true)"
  CGROUP_MEM_PSI="$(cat "${{MEM_PSI_FILE}}" 2>/dev/null || true)"
  CGROUP_MEM_PEAK="$(cat "${{MEM_PEAK_FILE}}" 2>/dev/null || true)"
  python3 - "${{ARTIFACTS_DIR}}/raw/psi_w6_${{mem_mib}}m.json" "${{SOAK_SUMMARY_FILE}}" "${{ARTIFACTS_DIR}}/raw/w6_corpus_manifest.json" "${{mem_mib}}" "${{cell_rc}}" "${{CGROUP_MEM_EVENTS}}" "${{CGROUP_MEM_PSI}}" "${{CGROUP_MEM_PEAK}}" <<'__PY_W6_PSI__'
import json, sys
from pathlib import Path
psi_out = Path(sys.argv[1])
soak_out = Path(sys.argv[2])
manifest = json.loads(Path(sys.argv[3]).read_text(encoding="utf-8"))
mem_mib = int(sys.argv[4])
rc = int(sys.argv[5])
ev_txt = sys.argv[6]
psi_txt = sys.argv[7]
pk_txt = sys.argv[8].strip()

events = {{}}
for line in ev_txt.splitlines():
    parts = line.strip().split()
    if len(parts) == 2 and parts[1].isdigit():
        events[parts[0]] = int(parts[1])

def _parse_psi(txt: str) -> dict[str, dict[str, float | int]]:
    out = {{}}
    for line in txt.splitlines():
        parts = line.strip().split()
        if parts and parts[0] in ("some", "full"):
            rec = {{}}
            for kv in parts[1:]:
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    rec[k] = int(v) if k == "total" else float(v)
            out[parts[0]] = rec
    return out

pressure = _parse_psi(psi_txt)
oom_kill_count = events.get("oom_kill")
peak_bytes = int(pk_txt) if pk_txt.isdigit() else 0
oom_killed = (rc == 134) or (rc == 137 and (oom_kill_count or 0) > 0) or ((oom_kill_count or 0) > 0)
timed_out = (rc == 124) or (rc == 137 and not oom_killed)
assert peak_bytes >= 32 * 1024 * 1024, f"Toy memory footprint in {{mem_mib}}MiB soak: peak_bytes={{peak_bytes}}"
assert "some" in pressure and "full" in pressure, f"Missing memory.pressure some/full: {{psi_txt!r}}"

if rc != 0 and not oom_killed and rc not in (124, 134, 137):
    raise SystemExit(f"FATAL: unexpected W6 soak failure mem={{mem_mib}}MiB rc={{rc}} events={{events}}")

if not soak_out.is_file():
    soak_out.write_text(json.dumps({{
        "oom_killed": oom_killed,
        "exit_code": rc,
        "frames_submitted": int(manifest["soak_frames_count"]),
        "memory_peak_bytes": peak_bytes,
        "workers": 4,
    }}, indent=2), encoding="utf-8")

psi_out.write_text(json.dumps({{
    "cgroup_mode": "direct_cgroup_v2_leaf",
    "workers": 4,
    "memory_max_mib": mem_mib,
    "memory_swap_max": 0,
    "exit_code": rc,
    "oom_killed": oom_killed,
    "timed_out": timed_out,
    "cgroup_oom_kill_count": oom_kill_count,
    "memory_peak_bytes": peak_bytes,
    "memory_peak_mib": round(peak_bytes / (1024 * 1024), 3),
    "memory_events": events,
    "memory_pressure": pressure,
    "frames_submitted": int(manifest["soak_frames_count"]),
    "corpus_total_bytes": int(manifest["soak_frames_total_html_bytes"]),
}}, indent=2), encoding="utf-8")
__PY_W6_PSI__
done

emit_sha256_manifest
"""
    )


def _slug_run_id(run_id: str) -> str:
    if not _RUN_ID_RE.match(run_id):
        raise SpecValidationError(
            f"Invalid run_id {run_id!r}; must match {_RUN_ID_RE.pattern}"
        )
    return run_id.replace("_", "-")[:20].rstrip("-")


def build_default_wave_plans(
    run_id: str,
    *,
    zone: str = DEFAULT_ZONE,
    c4a_zone: str = DEFAULT_C4A_ZONE,
    soak_timeout_s: int = 7200,
) -> dict[str, WavePlan]:
    """Build all 6 quota-compliant sequential Plane-3 wave plans (W1-W6)."""
    slug = _slug_run_id(run_id)
    base_labels = (
        ("suite", "athena-v5"),
        ("plane", "plane3"),
        ("datacloud", "antigravity"),
    )

    w1 = WavePlan(
        wave_id="W1",
        title="x86_64 C4-24-LSSD CPU/Mem/PMU/Toolchain/PGO+BOLT/cgroups-v2 Soak",
        description=(
            "c4-standard-24-lssd (SMT-off, ALL_CORE_MAX turbo with fallback, standard PMU): "
            "Mode A-CPU/Mem + Mode B-Pool + core_probe, perf stat Core/IPC/L1/L2/Branch/dTLB/iTLB, "
            "Rust 1.99.1 vs 1.100.0, FatLTO+CGU1, PGO + x86_64 llvm-bolt --instrument, x86-64-v3/v4, "
            "1M-page cgroups v2 (128/256/512 MiB, MemorySwapMax=0, PSI) LD_PRELOAD glibc/jemalloc/mimalloc "
            "soak (total 7200s across 9 cells), and cpu.max noisy-neighbor tail sweep."
        ),
        vms=(
            VmSpec(
                name=f"athena-w1-c4-{slug}",
                role="sut",
                machine_type="c4-standard-24-lssd",
                zone=zone,
                boot_disk_gb=120,
                image_family="debian-13",
                performance_monitoring_unit="standard",
                threads_per_core=1,
                turbo_mode="ALL_CORE_MAX",
                max_run_duration="4h",
                tags=(IAP_SSH_TAG, SUT_TAG),
                labels=(*base_labels, ("wave", "w1"), ("role", "sut")),
            ),
        ),
        workloads=(
            "mode_a_cpu_mem_mode_b_pool_core_probe",
            "perf_stat_core_ipc_l1_l2_branch_dtlb_itlb",
            "rust_1_99_1_vs_1_100_0",
            "fatlto_cgu1",
            "pgo_llvm_bolt_instrument_x86_64",
            "x86_64_v3_v4",
            "cgroup_v2_1m_soak_128_256_512_noswap_psi_ld_preload_glibc_jemalloc_mimalloc",
            "cpu_max_noisy_neighbor_tail_sweep",
        ),
        estimated_hours=3.0,
        remote_scripts={"sut": render_w1_x86_sut_script(run_id, soak_timeout_s=soak_timeout_s)},
        expected_parquet_tables=("runs_v5", "macroblock_timings_v5", "page_observations_v5"),
        requires_two_vm_vpc=False,
        soak_timeout_s=soak_timeout_s,
    )

    w2 = WavePlan(
        wave_id="W2",
        title="ARM64 C4A-16-LSSD Axion Neoverse-V2 LSE Full Linux Mirror",
        description=(
            "c4a-standard-16-lssd (debian-13-arm64, standard PMU, neoverse-v2 +lse, PGO + bolt-19 "
            "llvm-bolt --instrument, omitting --threads-per-core and --turbo-mode): full ARM64 Linux mirror of W1."
        ),
        vms=(
            VmSpec(
                name=f"athena-w2-c4a-{slug}",
                role="sut",
                machine_type="c4a-standard-16-lssd",
                zone=c4a_zone,
                boot_disk_gb=120,
                image_family="debian-13-arm64",
                performance_monitoring_unit="standard",
                threads_per_core=None,
                turbo_mode=None,
                max_run_duration="4h",
                tags=(IAP_SSH_TAG, SUT_TAG),
                labels=(*base_labels, ("wave", "w2"), ("role", "sut")),
            ),
        ),
        workloads=(
            "mode_a_cpu_mem_mode_b_pool_core_probe_arm64",
            "perf_stat_neoverse_v2_core_ipc_l1_l2_branch_dtlb_itlb",
            "rust_1_99_1_vs_1_100_0_arm64",
            "fatlto_cgu1_pgo_llvm_bolt_instrument_neoverse_v2_lse",
            "cgroup_v2_1m_soak_128_256_512_noswap_psi_ld_preload_glibc_jemalloc_mimalloc_arm64",
            "cpu_max_noisy_neighbor_tail_sweep_arm64",
        ),
        estimated_hours=3.0,
        remote_scripts={"sut": render_w2_arm64_sut_script(run_id, soak_timeout_s=soak_timeout_s)},
        expected_parquet_tables=("runs_v5", "macroblock_timings_v5", "page_observations_v5"),
        requires_two_vm_vpc=False,
        soak_timeout_s=soak_timeout_s,
    )

    w3 = WavePlan(
        wave_id="W3",
        title="2-VM VPC Separated Network/MCP/WAN/TLS/DNS/Happy-Eyeballs (x86_64 SUT)",
        description=(
            "n4-standard-16 Load-Gen <-> c4-standard-16-lssd SUT over dynamically detected VPC NIC "
            "(32/32 vCPU, 200/500 GB HDB): real h2_torture_origin + TLS-fronted mcp_sdk/rust VPC bind, "
            "C2 200k-1M Hawkes/Poisson, C7 1..512 MCP, SUT-filtered tc prio + netem 1/60/180ms "
            "+ gemodel + tbf (burst>=256kb, tso/gso off), TLS 1.3 cold vs resumed, DNS saturation "
            "+ dual-stack netns Happy Eyeballs."
        ),
        vms=(
            VmSpec(
                name=f"athena-w3-lg-{slug}",
                role="loadgen",
                machine_type="n4-standard-16",
                zone=zone,
                boot_disk_gb=80,
                image_family="debian-13",
                performance_monitoring_unit=None,
                threads_per_core=None,
                turbo_mode=None,
                max_run_duration="3h",
                tags=(IAP_SSH_TAG, LOADGEN_TAG),
                labels=(*base_labels, ("wave", "w3"), ("role", "loadgen")),
            ),
            VmSpec(
                name=f"athena-w3-c4-{slug}",
                role="sut",
                machine_type="c4-standard-16-lssd",
                zone=zone,
                boot_disk_gb=120,
                image_family="debian-13",
                performance_monitoring_unit="standard",
                threads_per_core=1,
                turbo_mode="ALL_CORE_MAX",
                max_run_duration="3h",
                tags=(IAP_SSH_TAG, SUT_TAG),
                labels=(*base_labels, ("wave", "w3"), ("role", "sut")),
            ),
        ),
        workloads=(
            "c2_200k_1m_hawkes_poisson",
            "c7_1_512_mcp",
            "sch_netem_wan_1_60_180ms_gemodel_tbf_sut_filtered_prio",
            "tls13_cold_vs_resumed",
            "dns_saturation_dualstack_netns_happy_eyeballs",
        ),
        estimated_hours=2.0,
        remote_scripts={
            "sut": render_two_vm_sut_script("W3", "x86_64", "c4-standard-16-lssd", run_id),
            "loadgen": render_two_vm_loadgen_script("W3", "x86_64", run_id),
        },
        expected_parquet_tables=("runs_v5", "macroblock_timings_v5"),
        requires_two_vm_vpc=True,
    )

    w4 = WavePlan(
        wave_id="W4",
        title="2-VM VPC Separated Network/MCP/WAN/TLS/DNS/Happy-Eyeballs (ARM64 SUT)",
        description=(
            "n4-standard-16 Load-Gen <-> c4a-standard-16-lssd ARM64 SUT over dynamically detected VPC NIC "
            "(32/32 vCPU, 200/500 GB HDB): real h2_torture_origin + TLS-fronted mcp_sdk/rust VPC bind, "
            "C2 200k-1M Hawkes/Poisson, C7 1..512 MCP, SUT-filtered tc prio + netem 1/60/180ms "
            "+ gemodel + tbf (burst>=256kb, tso/gso off), TLS 1.3 cold vs resumed, DNS saturation "
            "+ dual-stack netns Happy Eyeballs."
        ),
        vms=(
            VmSpec(
                name=f"athena-w4-lg-{slug}",
                role="loadgen",
                machine_type="n4-standard-16",
                zone=zone,
                boot_disk_gb=80,
                image_family="debian-13",
                performance_monitoring_unit=None,
                threads_per_core=None,
                turbo_mode=None,
                max_run_duration="3h",
                tags=(IAP_SSH_TAG, LOADGEN_TAG),
                labels=(*base_labels, ("wave", "w4"), ("role", "loadgen")),
            ),
            VmSpec(
                name=f"athena-w4-c4a-{slug}",
                role="sut",
                machine_type="c4a-standard-16-lssd",
                zone=c4a_zone,
                boot_disk_gb=120,
                image_family="debian-13-arm64",
                performance_monitoring_unit="standard",
                threads_per_core=None,
                turbo_mode=None,
                max_run_duration="3h",
                tags=(IAP_SSH_TAG, SUT_TAG),
                labels=(*base_labels, ("wave", "w4"), ("role", "sut")),
            ),
        ),
        workloads=(
            "c2_200k_1m_hawkes_poisson_arm64",
            "c7_1_512_mcp_arm64",
            "sch_netem_wan_1_60_180ms_gemodel_tbf_sut_filtered_prio_arm64",
            "tls13_cold_vs_resumed_arm64",
            "dns_saturation_dualstack_netns_happy_eyeballs_arm64",
        ),
        estimated_hours=2.0,
        remote_scripts={
            "sut": render_two_vm_sut_script("W4", "arm64", "c4a-standard-16-lssd", run_id),
            "loadgen": render_two_vm_loadgen_script("W4", "arm64", run_id),
        },
        expected_parquet_tables=("runs_v5", "macroblock_timings_v5"),
        requires_two_vm_vpc=True,
    )

    w5 = WavePlan(
        wave_id="W5",
        title="Visual CDM Real XeTeX + Poppler 200-DPI Math Oracle (120 Formulas)",
        description=(
            "n4-standard-16 running real texlive-xetex + lmodern + poppler-utils Visual CDM "
            "(200-DPI + per-token RGB Hungarian + affine RANSAC): fail-closed 120/120 gold "
            "reference_latex self-check + honest 6-contender candidate evaluation + F-ORACLES-01 validation."
        ),
        vms=(
            VmSpec(
                name=f"athena-w5-cdm-{slug}",
                role="cdm",
                machine_type="n4-standard-16",
                zone=zone,
                boot_disk_gb=120,
                image_family="debian-13",
                performance_monitoring_unit=None,
                threads_per_core=None,
                turbo_mode=None,
                max_run_duration="2h",
                tags=(IAP_SSH_TAG, SUT_TAG),
                labels=(*base_labels, ("wave", "w5"), ("role", "cdm")),
            ),
        ),
        workloads=(
            "texlive_xetex_lmodern_poppler_200dpi_visual_cdm",
            "per_token_rgb_hungarian_affine_ransac",
            "wikimedia_mathml_plus_webmainbench_120_gold_selfcheck_and_6_contender_eval",
        ),
        estimated_hours=1.5,
        remote_scripts={"cdm": render_w5_visual_cdm_script(run_id, formula_count=120)},
        expected_parquet_tables=("runs_v5", "page_observations_v5"),
        requires_two_vm_vpc=False,
        cdm_formula_count=120,
    )

    w6_soak = min(soak_timeout_s, 1800)
    w6 = WavePlan(
        wave_id="W6",
        title="x86_64 C4-16-LSSD Real Linux Hardening, cgroups v2 cpu.max/smaps_rollup & Suite C9 Gate",
        description=(
            "c4-standard-16-lssd running real Debian 13 verification of g19_11 under Rust 1.100.0 "
            "(CARGO_TARGET_DIR=test_target_new), mode_b_pool --budget-clock thread_cpu under cgroups v2 "
            "cpu.max=50000 100000, mode_a_mem --isolate-arms /proc/self/smaps_rollup across 5 arms, "
            "Suite C9 Legal Acquisition, and 128/256 MiB cgroups v2 soak with memory.events disambiguation."
        ),
        vms=(
            VmSpec(
                name=f"athena-w6-c4-{slug}",
                role="sut",
                machine_type="c4-standard-16-lssd",
                zone=zone,
                boot_disk_gb=120,
                image_family="debian-13",
                performance_monitoring_unit="standard",
                threads_per_core=1,
                turbo_mode="ALL_CORE_MAX",
                max_run_duration="3h",
                tags=(IAP_SSH_TAG, SUT_TAG),
                labels=(*base_labels, ("wave", "w6"), ("role", "sut")),
            ),
        ),
        workloads=(
            "g19_11_rust_1_100_0_test_target_new",
            "mode_b_pool_thread_cpu_cgroups_v2_cpumax_50000_100000",
            "mode_a_mem_isolate_arms_smaps_rollup_5_arms",
            "suite_c9_legal_acquisition_high_concurrency",
            "cgroup_v2_soak_128_256_memory_events_disambiguation",
        ),
        estimated_hours=1.0,
        remote_scripts={"sut": render_w6_verification_script(run_id, soak_timeout_s=w6_soak)},
        expected_parquet_tables=(),
        requires_two_vm_vpc=False,
        soak_timeout_s=w6_soak,
    )

    plans = {"W1": w1, "W2": w2, "W3": w3, "W4": w4, "W5": w5, "W6": w6}
    for plan in plans.values():
        validate_wave_quotas(plan)
    return plans



# ---------------------------------------------------------------------------
# Athena-CloudBench v6 Rust Wave Plans (W1v6, W2v6, W2b_v6, W3v6, W4v6, W5v6)
# ---------------------------------------------------------------------------

CLOUDRUN_ARTIFACT_REPO = "athena-v6"
CLOUDRUN_IMAGE_URI = (
    f"{AUTHORIZED_REGION}-docker.pkg.dev/{AUTHORIZED_PROJECT_ID}/{CLOUDRUN_ARTIFACT_REPO}/worker:w5v6"
)
CLOUDRUN_DOCKERFILE_REL = "athena-bench-rs/deploy/Dockerfile.cloudrun"
CLOUDRUN_DRIVER_REL = "athena-bench-rs/scripts/run_cloudrun_w5v6.py"

V6_BASE_LABELS: tuple[tuple[str, str], ...] = (
    ("suite", "athena-v6"),
    ("plane", "plane3"),
    ("datacloud", "antigravity"),
)
V6_CORPUS_MIN_DOCS = 1000
V6_REQUIRED_CORPORA: tuple[str, ...] = ("cc_warc_10k", "wikimedia_full")
V6_SOAK_MATRIX_CELLS = 12  # 4 allocators x 3 cgroup v2 memory limits
V6_ALLOCATOR_MATRIX: tuple[tuple[str, str], ...] = (
    ("system_glibc", "alloc-system"),
    ("jemalloc", "alloc-jemalloc"),
    ("mimalloc", "alloc-mimalloc"),
    ("snmalloc", "alloc-snmalloc"),
)
V6_CGROUP_MEM_MIBS: tuple[int, ...] = (128, 256, 512)
V6_WAN_PROFILES_MS: tuple[int, ...] = (1, 40, 180)
V6_MCP_SESSION_SWEEP: tuple[int, ...] = (1, 4, 16, 64, 128, 256, 512)
V6_C2_MIN_ARRIVALS = 200_000
PHASE_A_FROZEN_SHA = "61a9cad911a05cdaf593db87ddbfdf2161d37481"
_GCP_LABEL_KEY_RE = re.compile(r"^[a-z][a-z0-9_-]{0,62}$")
_GCP_LABEL_VAL_RE = re.compile(r"^[a-z0-9_-]{0,63}$")


@dataclass(frozen=True)
class CloudRunWavePlan:
    """Serverless Cloud Run validation plan for W5v6 (Direct VPC Egress vs default egress)."""

    wave_id: str
    title: str
    description: str
    project_id: str
    region: str
    artifact_repo: str
    image_uri: str
    dockerfile_relpath: str
    driver_script_relpath: str
    direct_vpc_service_name: str
    default_egress_service_name: str
    network: str
    subnet: str
    vpc_egress: str
    labels: tuple[tuple[str, str], ...]
    workloads: tuple[str, ...]
    estimated_cost_usd: float
    commands: Mapping[str, tuple[str, ...]]


def _validate_gcp_labels(labels: Sequence[tuple[str, str]]) -> str:
    if not labels:
        raise SpecValidationError("GCP resource labels must be non-empty.")
    parts: list[str] = []
    for k, v in labels:
        if not _GCP_LABEL_KEY_RE.match(k):
            raise SpecValidationError(f"Invalid GCP label key: {k!r}")
        if not _GCP_LABEL_VAL_RE.match(v):
            raise SpecValidationError(f"Invalid GCP label value for {k!r}: {v!r}")
        parts.append(f"{k}={v}")
    return ",".join(parts)


def build_artifact_registry_create_command(
    repo_name: str = CLOUDRUN_ARTIFACT_REPO,
    *,
    region: str = AUTHORIZED_REGION,
    project_id: str = AUTHORIZED_PROJECT_ID,
    labels: Sequence[tuple[str, str]] = (*V6_BASE_LABELS, ("wave", "w5v6")),
) -> list[str]:
    """Build verified `gcloud artifacts repositories create` command for W5v6."""
    _validate_project_id(project_id)
    if not _RFC1035_RE.match(repo_name):
        raise SpecValidationError(f"Invalid Artifact Registry repo name: {repo_name!r}")
    label_str = _validate_gcp_labels(labels)
    return [
        "gcloud",
        "artifacts",
        "repositories",
        "create",
        repo_name,
        "--repository-format=docker",
        f"--location={region}",
        f"--project={project_id}",
        f"--labels={label_str}",
        "--description=Athena-CloudBench v6 transient Cloud Run W5v6 image repository",
        "--quiet",
    ]


def build_artifact_registry_delete_image_command(
    image_uri: str = CLOUDRUN_IMAGE_URI,
    *,
    project_id: str = AUTHORIZED_PROJECT_ID,
) -> list[str]:
    """Build verified `gcloud artifacts docker images delete` teardown command."""
    _validate_project_id(project_id)
    expected_prefix = f"{AUTHORIZED_REGION}-docker.pkg.dev/{project_id}/"
    if not image_uri.startswith(expected_prefix):
        raise SpecValidationError(
            f"Artifact Registry image URI {image_uri!r} MUST reside under {expected_prefix!r}."
        )
    return [
        "gcloud",
        "artifacts",
        "docker",
        "images",
        "delete",
        image_uri,
        "--delete-tags",
        f"--project={project_id}",
        "--quiet",
    ]


def build_artifact_registry_delete_repo_command(
    repo_name: str = CLOUDRUN_ARTIFACT_REPO,
    *,
    region: str = AUTHORIZED_REGION,
    project_id: str = AUTHORIZED_PROJECT_ID,
) -> list[str]:
    """Build verified `gcloud artifacts repositories delete` zero-orphan teardown command."""
    _validate_project_id(project_id)
    if not _RFC1035_RE.match(repo_name):
        raise SpecValidationError(f"Invalid Artifact Registry repo name: {repo_name!r}")
    return [
        "gcloud",
        "artifacts",
        "repositories",
        "delete",
        repo_name,
        f"--location={region}",
        f"--project={project_id}",
        "--quiet",
    ]


def build_cloudrun_deploy_command(
    service_name: str,
    image_uri: str = CLOUDRUN_IMAGE_URI,
    *,
    egress_mode: str = "direct_vpc",
    region: str = AUTHORIZED_REGION,
    project_id: str = AUTHORIZED_PROJECT_ID,
    network: str = VPC_NETWORK,
    subnet: str = SUBNET_NAME,
    vpc_egress: str = "all-traffic",
    cpu: str = "2",
    memory: str = "1Gi",
    concurrency: int = 32,
    min_instances: int = 0,
    max_instances: int = 2,
    cpu_throttling: bool = True,
    labels: Sequence[tuple[str, str]] | None = None,
) -> list[str]:
    """Build verified `gcloud run deploy` command for W5v6 Direct VPC Egress or default egress."""
    _validate_project_id(project_id)
    if not _RFC1035_RE.match(service_name):
        raise SpecValidationError(f"Invalid Cloud Run service name (RFC 1035): {service_name!r}")
    if egress_mode not in {"direct_vpc", "default"}:
        raise SpecValidationError(
            f"egress_mode must be 'direct_vpc' or 'default', got {egress_mode!r}"
        )
    if vpc_egress not in {"all-traffic", "private-ranges-only"}:
        raise SpecValidationError(f"Invalid vpc_egress mode: {vpc_egress!r}")
    expected_prefix = f"{region}-docker.pkg.dev/{project_id}/"
    if not image_uri.startswith(expected_prefix):
        raise SpecValidationError(
            f"Cloud Run image URI {image_uri!r} MUST reside under {expected_prefix!r}."
        )
    if concurrency < 1 or concurrency > 1000:
        raise SpecValidationError(f"Cloud Run concurrency out of range: {concurrency}")
    if min_instances < 0 or max_instances < 1 or min_instances > max_instances:
        raise SpecValidationError(
            f"Invalid Cloud Run scaling bounds: min={min_instances}, max={max_instances}"
        )

    effective_labels = (
        tuple(labels)
        if labels is not None
        else (*V6_BASE_LABELS, ("wave", "w5v6"), ("egress", egress_mode.replace("_", "-")))
    )
    label_str = _validate_gcp_labels(effective_labels)

    cmd = [
        "gcloud",
        "run",
        "deploy",
        service_name,
        f"--image={image_uri}",
        f"--region={region}",
        f"--project={project_id}",
        "--platform=managed",
        "--no-allow-unauthenticated",
        "--port=8080",
        f"--cpu={cpu}",
        f"--memory={memory}",
        f"--concurrency={concurrency}",
        f"--min-instances={min_instances}",
        f"--max-instances={max_instances}",
        "--cpu-throttling" if cpu_throttling else "--no-cpu-throttling",
        f"--labels={label_str}",
        f"--set-env-vars=ATHENA_CLOUDRUN_EGRESS_MODE={egress_mode},ATHENA_WAVE_ID=W5v6",
    ]
    if egress_mode == "direct_vpc":
        if network != VPC_NETWORK or subnet != SUBNET_NAME:
            raise SpecValidationError(
                f"Direct VPC Egress MUST attach to {VPC_NETWORK}/{SUBNET_NAME}, got {network}/{subnet}."
            )
        cmd.extend(
            [
                f"--network={network}",
                f"--subnet={subnet}",
                f"--vpc-egress={vpc_egress}",
            ]
        )
    else:
        cmd.append("--clear-network")
    cmd.append("--quiet")
    return cmd


def build_cloudrun_delete_command(
    service_name: str,
    *,
    region: str = AUTHORIZED_REGION,
    project_id: str = AUTHORIZED_PROJECT_ID,
) -> list[str]:
    """Build verified `gcloud run services delete` teardown command."""
    _validate_project_id(project_id)
    if not _RFC1035_RE.match(service_name):
        raise SpecValidationError(f"Invalid Cloud Run service name for delete: {service_name!r}")
    return [
        "gcloud",
        "run",
        "services",
        "delete",
        service_name,
        f"--region={region}",
        f"--project={project_id}",
        "--quiet",
    ]


def build_cloudrun_list_command(
    *,
    region: str = AUTHORIZED_REGION,
    project_id: str = AUTHORIZED_PROJECT_ID,
) -> list[str]:
    """Build verified `gcloud run services list` orphan-verification command."""
    _validate_project_id(project_id)
    return [
        "gcloud",
        "run",
        "services",
        "list",
        f"--region={region}",
        f"--project={project_id}",
        "--format=json",
        "--quiet",
    ]


def build_w5v6_cloudrun_plan(
    run_id: str,
    *,
    region: str = AUTHORIZED_REGION,
    project_id: str = AUTHORIZED_PROJECT_ID,
    artifact_repo: str = CLOUDRUN_ARTIFACT_REPO,
    image_uri: str = CLOUDRUN_IMAGE_URI,
    network: str = VPC_NETWORK,
    subnet: str = SUBNET_NAME,
    vpc_egress: str = "all-traffic",
) -> CloudRunWavePlan:
    """Build complete validated W5v6 Cloud Run Direct VPC Egress vs default egress plan."""
    _validate_project_id(project_id)
    slug = _slug_run_id(run_id)
    direct_svc = f"athena-w5v6-directvpc-{slug}"
    default_svc = f"athena-w5v6-default-{slug}"
    labels = (*V6_BASE_LABELS, ("wave", "w5v6"))

    commands: dict[str, tuple[str, ...]] = {
        "create_ar_repo": tuple(
            build_artifact_registry_create_command(
                artifact_repo, region=region, project_id=project_id, labels=labels
            )
        ),
        "deploy_direct_vpc": tuple(
            build_cloudrun_deploy_command(
                direct_svc,
                image_uri,
                egress_mode="direct_vpc",
                region=region,
                project_id=project_id,
                network=network,
                subnet=subnet,
                vpc_egress=vpc_egress,
            )
        ),
        "deploy_default_egress": tuple(
            build_cloudrun_deploy_command(
                default_svc,
                image_uri,
                egress_mode="default",
                region=region,
                project_id=project_id,
            )
        ),
        "list_services": tuple(
            build_cloudrun_list_command(region=region, project_id=project_id)
        ),
        "delete_direct_vpc": tuple(
            build_cloudrun_delete_command(direct_svc, region=region, project_id=project_id)
        ),
        "delete_default_egress": tuple(
            build_cloudrun_delete_command(default_svc, region=region, project_id=project_id)
        ),
        "delete_ar_image": tuple(
            build_artifact_registry_delete_image_command(image_uri, project_id=project_id)
        ),
        "delete_ar_repo": tuple(
            build_artifact_registry_delete_repo_command(
                artifact_repo, region=region, project_id=project_id
            )
        ),
    }

    return CloudRunWavePlan(
        wave_id="W5v6",
        title="Cloud Run Direct VPC Egress vs Default Egress (Cold-Start, Warm p50/p99, Billing Metrics)",
        description=(
            "Transient Cloud Run (us-central1) validation building & pushing Dockerfile.cloudrun "
            f"to {image_uri}, deploying paired Direct VPC Egress (--network={network} --subnet={subnet}) "
            "and default egress services, measuring cold-start, warm p50/p99, active/idle CPU+RAM "
            "billing metrics, and tearing down all Cloud Run services + Artifact Registry repo/images (0 orphans)."
        ),
        project_id=project_id,
        region=region,
        artifact_repo=artifact_repo,
        image_uri=image_uri,
        dockerfile_relpath=CLOUDRUN_DOCKERFILE_REL,
        driver_script_relpath=CLOUDRUN_DRIVER_REL,
        direct_vpc_service_name=direct_svc,
        default_egress_service_name=default_svc,
        network=network,
        subnet=subnet,
        vpc_egress=vpc_egress,
        labels=labels,
        workloads=(
            "cloudrun_artifact_registry_build_push_w5v6",
            "cloudrun_direct_vpc_egress_vs_default_egress",
            "cloudrun_cold_start_and_warm_p50_p99",
            "cloudrun_active_idle_cpu_ram_billing_metrics",
            "cloudrun_zero_orphan_service_and_ar_teardown",
        ),
        estimated_cost_usd=0.25,
        commands=commands,
    )


def _render_v6_src_immutability_snippet(wave_id: str) -> str:
    return f"""
# Emit verified Phase-A src/ & results/core-research-cloud-024/ immutability receipt (fail-closed)
python3 - "${{WORK_SRC}}" "${{ARTIFACTS_DIR}}/raw/src_immutability_receipt.json" {shlex.quote(wave_id)} {shlex.quote(PHASE_A_FROZEN_SHA)} <<'__PY_V6_IMMUT__'
import datetime as dt
import hashlib
import json
import subprocess
import sys
from pathlib import Path

repo_root = Path(sys.argv[1])
out_path = Path(sys.argv[2])
wave_id = sys.argv[3]
phase_a_sha = sys.argv[4]

src_dir = repo_root / "src"
res_dir = repo_root / "results" / "core-research-cloud-024"
assert src_dir.is_dir(), f"Missing src/ directory at {{src_dir}}"
assert res_dir.is_dir(), f"Missing results/core-research-cloud-024/ at {{res_dir}}"

actual_src = {{
    fp.relative_to(repo_root).as_posix(): hashlib.sha256(fp.read_bytes()).hexdigest()
    for fp in sorted(src_dir.rglob("*"))
    if fp.is_file()
}}
actual_res = {{
    fp.relative_to(repo_root).as_posix(): hashlib.sha256(fp.read_bytes()).hexdigest()
    for fp in sorted(res_dir.rglob("athena_bench_v2_*.json"))
    if fp.is_file()
}}
assert len(actual_src) == 14, f"Expected 14 Phase-A src/ files, found {{len(actual_src)}}"
assert len(actual_res) == 5, f"Expected 5 Phase-A cloud-024 JSONs, found {{len(actual_res)}}"

prov_path = repo_root / ".athena_repo_provenance.json"
git_sha = "unknown"
git_branch = "unknown"
verification_mode = "git_diff"

if prov_path.is_file():
    prov = json.loads(prov_path.read_text(encoding="utf-8"))
    expected_src = prov.get("src_sha256", {{}})
    assert expected_src, "Empty src_sha256 in .athena_repo_provenance.json"
    assert actual_src == expected_src, "Phase-A src/ SHA-256 mismatch against provenance manifest!"
    expected_res = prov.get("results_024_sha256")
    if expected_res:
        assert actual_res == expected_res, "Phase-A results/core-research-cloud-024/ SHA-256 mismatch!"
    git_sha = str(prov.get("git_sha", "unknown"))
    git_branch = str(prov.get("git_branch", "unknown"))
    verification_mode = "bundle_provenance_manifest"
else:
    diff_proc = subprocess.run(
        [
            "git",
            "-C",
            str(repo_root),
            "diff",
            f"{{phase_a_sha}}..HEAD",
            "--exit-code",
            "--",
            "src/",
            "results/core-research-cloud-024/",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert diff_proc.returncode == 0, f"Phase-A git diff non-zero ({{diff_proc.returncode}}): {{diff_proc.stderr}}"
    git_sha = subprocess.check_output(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"], text=True
    ).strip()
    git_branch = subprocess.check_output(
        ["git", "-C", str(repo_root), "rev-parse", "--abbrev-ref", "HEAD"], text=True
    ).strip()

out_path.write_text(
    json.dumps(
        {{
            "wave_id": wave_id,
            "suite": "athena-v6",
            "verification_mode": verification_mode,
            "git_sha": git_sha,
            "git_branch": git_branch,
            "phase_a_sha": phase_a_sha,
            "src_file_count": len(actual_src),
            "results_024_file_count": len(actual_res),
            "src_matches_phase_a_61a9cad": True,
            "src_sha256": actual_src,
            "results_024_sha256": actual_res,
            "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        }},
        indent=2,
        sort_keys=True,
    )
    + "\\n",
    encoding="utf-8",
)
__PY_V6_IMMUT__
"""


def _render_v6_cpu_mem_pmu_wave_script(
    *,
    wave_id: str,
    arch: str,
    machine_type: str,
    plane_id: str,
    perf_events: str,
    pmu_hardware_expected: bool,
    target_cpus: Sequence[str],
    extra_rustflags: str,
    run_id: str,
    soak_timeout_s: int,
    sample_docs: int = V6_CORPUS_MIN_DOCS,
) -> str:
    if sample_docs < V6_CORPUS_MIN_DOCS:
        raise SpecValidationError(
            f"Wave {wave_id} sample_docs={sample_docs} violates v6 minimum {V6_CORPUS_MIN_DOCS} real docs."
        )
    quoted_run = shlex.quote(run_id)
    wave_lower = wave_id.lower()
    cpus_bash = " ".join(shlex.quote(c) for c in target_cpus)
    cpus_json = json.dumps(list(target_cpus))
    enable_bolt = arch in {"x86_64", "arm64"}
    per_cell_soak_s = compute_per_cell_soak_timeout_s(soak_timeout_s, V6_SOAK_MATRIX_CELLS)
    opt_flags = ["FatLTO+CGU1", "PGO", "llvm-bolt --instrument"] if enable_bolt else ["FatLTO+CGU1", "PGO"]
    opt_flags_json = json.dumps(opt_flags)
    pgo_emit_relocs_flag = " -Clink-arg=-Wl,--emit-relocs" if enable_bolt else ""

    if enable_bolt:
        bolt_stage_block = """
    # Stage 3: llvm-bolt/llvm-bolt-19 --instrument on athena-harness + real staged shard training + relink
    LLVM_BOLT_BIN="$(resolve_llvm_bolt)"
    LLVM_BOLT_REAL="$(readlink -f "${LLVM_BOLT_BIN}" 2>/dev/null || echo "${LLVM_BOLT_BIN}")"
    MERGE_FDATA_BIN="$(resolve_merge_fdata)"
    BOLT_DEFAULT_LIBDIR="$(cd "$(dirname "${LLVM_BOLT_REAL}")/.." 2>/dev/null && pwd)/lib"
    BOLT_FDATA_DIR="${WORK_ROOT}/bolt_v6_${tc_slug}_${cpu}_fdata"
    BOLT_DATA="${WORK_ROOT}/bolt_v6_${tc_slug}_${cpu}_harness.fdata"
    rm -rf "${BOLT_FDATA_DIR}" "${BOLT_DATA}" "${HARNESS_BIN}.inst" "${HARNESS_BIN}.bolt"
    mkdir -p "${BOLT_FDATA_DIR}"
    BOLT_INST_ARGS=(--instrument --instrumentation-file="${BOLT_FDATA_DIR}/athena_harness.fdata" --instrumentation-file-append-pid)
    if [[ ! -f "${BOLT_DEFAULT_LIBDIR}/libbolt_rt_instr.a" ]]; then
      if _rt_cand="$(resolve_bolt_rt_instr 2>/dev/null)"; then
        BOLT_RT_REL="$(python3 -c 'import os,sys; print(os.path.relpath(sys.argv[1], sys.argv[2]))' "${_rt_cand}" "${BOLT_DEFAULT_LIBDIR}")"
        BOLT_INST_ARGS+=(--runtime-instrumentation-lib="${BOLT_RT_REL}")
      fi
    fi
    "${LLVM_BOLT_REAL}" "${HARNESS_BIN}" "${BOLT_INST_ARGS[@]}" -o "${HARNESS_BIN}.inst"
    "${HARNESS_BIN}.inst" mode-cpu \\
      --input "${CORPUS_INPUT_DIR}" \\
      --max-docs "${SAMPLE_DOCS}" \\
      --macroblocks 2 \\
      --warmup-blocks 1 \\
      --cohort-id "${WAVE_ID}_bolt_train_${tc_slug}_${cpu}" \\
      --baseline athena_breakthrough_61a9cad \\
      --contenders candidate_v6_full,lol_html,html5gum,dom_smoothie,lexbor_pure \\
      --run-id "${RUN_ID}" \\
      --plane-id "${PLANE_ID}" \\
      --git-sha "${GIT_SHA}" \\
      --out-dir "${WORK_ROOT}/bolt_train_out_${tc_slug}_${cpu}" \\
      > "${ARTIFACTS_DIR}/raw/bolt_train_${tc_slug}_${cpu}.json"
    FDATA_FILES=()
    while IFS= read -r -d '' _fd; do
      FDATA_FILES+=("${_fd}")
    done < <(find "${BOLT_FDATA_DIR}" -maxdepth 1 -type f -name '*.fdata*' -size +0c -print0 | sort -z)
    [[ "${#FDATA_FILES[@]}" -gt 0 ]] || { echo "FATAL: no non-empty BOLT .fdata files in ${BOLT_FDATA_DIR}" >&2; exit 1; }
    "${MERGE_FDATA_BIN}" "${FDATA_FILES[@]}" -o "${BOLT_DATA}"
    [[ -s "${BOLT_DATA}" ]] || { echo "FATAL: empty BOLT profile ${BOLT_DATA}" >&2; exit 1; }
    "${LLVM_BOLT_REAL}" "${HARNESS_BIN}" -o "${HARNESS_BIN}.bolt" -data="${BOLT_DATA}" \\
      -reorder-blocks=ext-tsp -reorder-functions=hfsort -split-functions -dyno-stats \\
      > "${ARTIFACTS_DIR}/raw/bolt_relink_${tc_slug}_${cpu}.log" 2>&1
    [[ -x "${HARNESS_BIN}.bolt" ]] || { echo "FATAL: BOLT relinked athena-harness missing" >&2; exit 1; }
    HARNESS_EVAL_BIN="${HARNESS_BIN}.bolt"
"""
    else:
        bolt_stage_block = """
    HARNESS_EVAL_BIN="${HARNESS_BIN}"
"""

    if pmu_hardware_expected:
        perf_run_block = """
    perf stat -x , -e "${PERF_EVENTS}" -o "${ARTIFACTS_DIR}/raw/perf_${tc_slug}_${cpu}.csv" -- \\
      "${HARNESS_EVAL_BIN}" mode-cpu \\
        --input "${CORPUS_INPUT_DIR}" \\
        --max-docs "${SAMPLE_DOCS}" \\
        --macroblocks 4 \\
        --warmup-blocks 1 \\
        --cohort-id "${WAVE_ID}_${tc_slug}_${cpu}" \\
        --baseline athena_breakthrough_61a9cad \\
        --contenders candidate_v6_full,lol_html,html5gum,dom_smoothie,lexbor_pure \\
        --run-id "${RUN_ID}" \\
        --plane-id "${PLANE_ID}" \\
        --git-sha "${GIT_SHA}" \\
        --out-dir "${CPU_OUT}" \\
        > "${ARTIFACTS_DIR}/raw/mode_cpu_${tc_slug}_${cpu}.json"
"""
    else:
        perf_run_block = """
    if ! perf stat -x , -e "${PERF_EVENTS}" -o "${ARTIFACTS_DIR}/raw/perf_${tc_slug}_${cpu}.csv" -- \\
      "${HARNESS_EVAL_BIN}" mode-cpu \\
        --input "${CORPUS_INPUT_DIR}" \\
        --max-docs "${SAMPLE_DOCS}" \\
        --macroblocks 4 \\
        --warmup-blocks 1 \\
        --cohort-id "${WAVE_ID}_${tc_slug}_${cpu}" \\
        --baseline athena_breakthrough_61a9cad \\
        --contenders candidate_v6_full,lol_html,html5gum,dom_smoothie,lexbor_pure \\
        --run-id "${RUN_ID}" \\
        --plane-id "${PLANE_ID}" \\
        --git-sha "${GIT_SHA}" \\
        --out-dir "${CPU_OUT}" \\
        > "${ARTIFACTS_DIR}/raw/mode_cpu_${tc_slug}_${cpu}.json"; then
      perf stat -x , -e "task-clock,context-switches,cpu-migrations,page-faults" \\
        -o "${ARTIFACTS_DIR}/raw/perf_${tc_slug}_${cpu}.csv" -- \\
        "${HARNESS_EVAL_BIN}" mode-cpu \\
          --input "${CORPUS_INPUT_DIR}" \\
          --max-docs "${SAMPLE_DOCS}" \\
          --macroblocks 4 \\
          --warmup-blocks 1 \\
          --cohort-id "${WAVE_ID}_${tc_slug}_${cpu}" \\
          --baseline athena_breakthrough_61a9cad \\
          --contenders candidate_v6_full,lol_html,html5gum,dom_smoothie,lexbor_pure \\
          --run-id "${RUN_ID}" \\
          --plane-id "${PLANE_ID}" \\
          --git-sha "${GIT_SHA}" \\
          --out-dir "${CPU_OUT}" \\
          > "${ARTIFACTS_DIR}/raw/mode_cpu_${tc_slug}_${cpu}.json"
    fi
"""

    return (
        _common_lssd_mount_prelude()
        + _debian13_rustup_bootstrap_snippet(install_bolt=enable_bolt, toolchains=("1.99.1", "1.100.0"))
        + f"""
RUN_ID={quoted_run}
WAVE_ID={shlex.quote(wave_id)}
PLANE_ID={shlex.quote(plane_id)}
SAMPLE_DOCS={int(sample_docs)}
SOAK_TIMEOUT_S={int(soak_timeout_s)}
PER_CELL_SOAK_TIMEOUT_S={int(per_cell_soak_s)}
CORPUS_DIR="${{ATHENA_V6_CORPUS_DIR:-/var/tmp/athena_v6_corpus}}"

mount_lssd
if mountpoint -q /mnt/lssd 2>/dev/null; then
  WORK_ROOT="/mnt/lssd"
else
  WORK_ROOT="/var/tmp/athena_v6_work"
  mkdir -p "${{WORK_ROOT}}"
fi

bootstrap_debian13_rust_env

# 1. System & Hardware PMU inspection
uname -a > "${{ARTIFACTS_DIR}}/raw/uname.txt"
lscpu > "${{ARTIFACTS_DIR}}/raw/lscpu.txt"
sudo sysctl -w kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0 || true
if command -v perf >/dev/null 2>&1; then
  perf list > "${{ARTIFACTS_DIR}}/raw/perf_list.txt" 2>&1 || true
fi

PERF_EVENTS={shlex.quote(perf_events)}
RUST_TOOLCHAINS=("1.99.1" "1.100.0")
TARGET_CPUS=({cpus_bash})
EXTRA_RUSTFLAGS={shlex.quote(extra_rustflags)}
ALLOCATOR_SPECS=("system_glibc:alloc-system" "jemalloc:alloc-jemalloc" "mimalloc:alloc-mimalloc" "snmalloc:alloc-snmalloc")
CGROUP_MEM_MIBS=(128 256 512)

WORK_SRC="${{WORK_ROOT}}/athena"
if [[ -d "${{REPO_DIR}}" && ! -d "${{WORK_SRC}}" ]]; then
  mkdir -p "${{WORK_SRC}}"
  cp -a "${{REPO_DIR}}/." "${{WORK_SRC}}/"
fi
BENCH_MANIFEST="${{WORK_SRC}}/athena-bench-rs/Cargo.toml"
[[ -f "${{WORK_SRC}}/Cargo.toml" ]] || {{ echo "FATAL: missing ${{WORK_SRC}}/Cargo.toml" >&2; exit 1; }}
[[ -f "${{BENCH_MANIFEST}}" ]] || {{ echo "FATAL: missing ${{BENCH_MANIFEST}}" >&2; exit 1; }}
"""
        + _render_v6_src_immutability_snippet(wave_id)
        + f"""
GIT_SHA="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["git_sha"])' "${{ARTIFACTS_DIR}}/raw/src_immutability_receipt.json")"
if [[ ! "${{GIT_SHA}}" =~ ^[0-9a-f]{{7,40}}$ ]]; then
  GIT_SHA={shlex.quote(PHASE_A_FROZEN_SHA)}
fi

# 2. Strict fail-closed staging & verification of n >= 1,000 stratified real cc_warc_10k + wikimedia_full Parquet shards (ZERO toy fallback)
if [[ -n "${{ATHENA_V6_CORPUS_TAR_URL:-}}" ]]; then
  mkdir -p "${{CORPUS_DIR}}"
  CORPUS_TAR="${{WORK_ROOT}}/athena_v6_corpus_shard.tar.gz"
  curl --proto '=https' --tlsv1.2 --fail -sSLo "${{CORPUS_TAR}}" "${{ATHENA_V6_CORPUS_TAR_URL}}"
  if [[ -n "${{ATHENA_V6_CORPUS_SHA256:-}}" ]]; then
    echo "${{ATHENA_V6_CORPUS_SHA256}}  ${{CORPUS_TAR}}" | sha256sum -c -
  fi
  tar -xzf "${{CORPUS_TAR}}" -C "${{CORPUS_DIR}}"
fi

FLAT_CORPUS_DIR="${{WORK_ROOT}}/v6_flat_shards"
python3 - "${{CORPUS_DIR}}" "${{SAMPLE_DOCS}}" "${{ARTIFACTS_DIR}}/raw/v6_staged_corpus_verification.json" "${{FLAT_CORPUS_DIR}}" <<'__PY_V6_CORPUS__'
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

corpus_dir = Path(sys.argv[1])
min_docs = int(sys.argv[2])
out_path = Path(sys.argv[3])
flat_dir = Path(sys.argv[4])

if not corpus_dir.is_dir():
    raise SystemExit(
        f"FATAL: Staged v6 Parquet corpus directory missing: {{corpus_dir}} (zero toy fallback allowed)"
    )

parquet_files = sorted(p for p in corpus_dir.rglob("*.parquet") if p.is_file())
if not parquet_files:
    raise SystemExit(f"FATAL: No .parquet shards found under {{corpus_dir}} (zero toy fallback allowed)")

shard_records = []
cc_shards: list[Path] = []
wiki_shards: list[Path] = []
other_shards: list[Path] = []
for pq in parquet_files:
    size = pq.stat().st_size
    if size < 4096:
        raise SystemExit(f"FATAL: Parquet shard {{pq}} unexpectedly small ({{size}} bytes < 4096)")
    with pq.open("rb") as fh:
        head = fh.read(4)
        fh.seek(-4, 2)
        tail = fh.read(4)
    if head != b"PAR1" or tail != b"PAR1":
        raise SystemExit(f"FATAL: Invalid Parquet magic bytes in {{pq}}: head={{head!r}} tail={{tail!r}}")
    rel = pq.relative_to(corpus_dir).as_posix()
    shard_records.append(
        {{
            "path": rel,
            "size_bytes": size,
            "sha256": hashlib.sha256(pq.read_bytes()).hexdigest(),
        }}
    )
    if "cc_warc_10k" in rel:
        cc_shards.append(pq)
    elif "wikimedia_full" in rel:
        wiki_shards.append(pq)
    else:
        other_shards.append(pq)

manifest_candidates = [
    corpus_dir / "staged_shard_manifest.json",
    corpus_dir / "corpus_manifest_v6.json",
]
manifest_path = next((p for p in manifest_candidates if p.is_file()), None)
if manifest_path is None:
    raise SystemExit(
        f"FATAL: Missing staged_shard_manifest.json or corpus_manifest_v6.json in {{corpus_dir}}"
    )
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

datasets_present: dict[str, int] = {{}}
truncated_total = int(manifest.get("total_truncated_rows", 0))
raw_datasets = manifest.get("datasets", [])
if isinstance(raw_datasets, list):
    for entry in raw_datasets:
        if isinstance(entry, dict):
            name = str(entry.get("corpus") or entry.get("dataset") or entry.get("name") or "")
            cnt = int(
                entry.get("total_docs")
                or entry.get("doc_count")
                or entry.get("rows")
                or entry.get("total_rows")
                or 0
            )
            truncated_total += int(entry.get("truncated_count", 0))
            if name:
                datasets_present[name] = cnt
elif isinstance(raw_datasets, dict):
    for name, val in raw_datasets.items():
        if isinstance(val, dict):
            datasets_present[str(name)] = int(
                val.get("total_docs")
                or val.get("doc_count")
                or val.get("rows")
                or val.get("total_rows")
                or 0
            )
            truncated_total += int(val.get("truncated_count", 0))
        elif isinstance(val, int):
            datasets_present[str(name)] = val

for req in ("cc_warc_10k", "wikimedia_full"):
    if datasets_present.get(req, 0) <= 0:
        raise SystemExit(
            f"FATAL: Required stratified real corpus {{req!r}} missing or empty in {{manifest_path}} "
            f"(found={{datasets_present}})"
        )

stratified_total = datasets_present["cc_warc_10k"] + datasets_present["wikimedia_full"]
if stratified_total < min_docs:
    raise SystemExit(
        f"FATAL: Stratified cc_warc_10k + wikimedia_full doc_count={{stratified_total}} < required {{min_docs}}"
    )
if truncated_total != 0:
    raise SystemExit(f"FATAL: Staged corpus manifest reports non-zero truncated rows: {{truncated_total}}")

# Build flat direct-child shard view (athena-harness load_doc_records reads direct *.parquet children)
# Interleave cc_warc_10k & wikimedia_full shards so --max-docs 1000 covers BOTH real corpora!
if flat_dir.exists():
    shutil.rmtree(flat_dir)
flat_dir.mkdir(parents=True, exist_ok=True)
ordered_flat: list[tuple[str, Path]] = []
if cc_shards or wiki_shards:
    max_len = max(len(cc_shards), len(wiki_shards))
    for i in range(max_len):
        if i < len(cc_shards):
            ordered_flat.append(("cc_warc_10k", cc_shards[i]))
        if i < len(wiki_shards):
            ordered_flat.append(("wikimedia_full", wiki_shards[i]))
else:
    for pq in other_shards:
        ordered_flat.append(("stratified", pq))

linked_names: list[str] = []
for idx, (tag, pq) in enumerate(ordered_flat):
    link_name = f"{{idx:04d}}_{{tag}}_{{pq.name}}"
    os.symlink(pq.resolve(), flat_dir / link_name)
    linked_names.append(link_name)

out_path.write_text(
    json.dumps(
        {{
            "corpus_dir": str(corpus_dir),
            "flat_corpus_dir": str(flat_dir),
            "manifest_path": str(manifest_path),
            "required_corpora": ["cc_warc_10k", "wikimedia_full"],
            "datasets_present": datasets_present,
            "stratified_cc_wiki_docs": stratified_total,
            "sample_docs_target": min_docs,
            "parquet_shard_count": len(shard_records),
            "flat_interleaved_shards": linked_names[:10],
            "shards": shard_records,
            "toy_fallback_allowed": False,
        }},
        indent=2,
        sort_keys=True,
    )
    + "\\n",
    encoding="utf-8",
)
__PY_V6_CORPUS__
CORPUS_INPUT_DIR="${{FLAT_CORPUS_DIR}}"

cat > "${{ARTIFACTS_DIR}}/raw/{wave_lower}_execution_plan.json" <<EOF
{{
  "run_id": "${{RUN_ID}}",
  "wave_id": "{wave_id}",
  "suite": "athena-v6",
  "plane_id": "{plane_id}",
  "arch": "{arch}",
  "machine_type": "{machine_type}",
  "sample_docs": {int(sample_docs)},
  "corpora": ["cc_warc_10k", "wikimedia_full"],
  "toy_fallback_allowed": false,
  "perf_events": "${{PERF_EVENTS}}",
  "pmu_hardware_expected": {"true" if pmu_hardware_expected else "false"},
  "rust_toolchains": ["1.99.1", "1.100.0"],
  "toolchain_labels": ["rust_1_99_1", "rust_1_100_0"],
  "optimization_flags": {opt_flags_json},
  "bolt_enabled": {"true" if enable_bolt else "false"},
  "target_cpus": {cpus_json},
  "extra_rustflags": "{extra_rustflags}",
  "allocator_features": ["alloc-system", "alloc-jemalloc", "alloc-mimalloc", "alloc-snmalloc"],
  "cgroup_v2_memory_mib": [128, 256, 512],
  "cgroup_v2_memory_swap_max": 0,
  "cgroup_v2_cpu_quota": "50%",
  "cgroup_v2_psi_enabled": true,
  "soak_timeout_s": ${{SOAK_TIMEOUT_S}},
  "per_cell_soak_timeout_s": ${{PER_CELL_SOAK_TIMEOUT_S}}
}}
EOF

# 3. Build static liblexbor for athena-arena / athena-harness
rm -rf "${{WORK_ROOT}}/athena_lexbor_v6"
bash "${{WORK_SRC}}/cloud_experiments/lexbor/build_and_smoke.sh" "${{WORK_ROOT}}/athena_lexbor_v6"
LEXBOR_LIB_DIR="${{WORK_ROOT}}/athena_lexbor_v6/install-none/lib"
if [[ ! -f "${{LEXBOR_LIB_DIR}}/liblexbor_static.a" && -f "${{WORK_ROOT}}/athena_lexbor_v6/install-none/lib64/liblexbor_static.a" ]]; then
  LEXBOR_LIB_DIR="${{WORK_ROOT}}/athena_lexbor_v6/install-none/lib64"
fi
export ATHENA_LEXBOR_LIB_DIR="${{LEXBOR_LIB_DIR}}"
export ATHENA_LEXBOR_INCLUDE_DIR="${{WORK_ROOT}}/athena_lexbor_v6/install-none/include"
export ATHENA_LEXBOR_ARCHIVE="${{WORK_ROOT}}/athena_lexbor_v6/lexbor-2ae88a1c6b5261830eff73ee12bb3cdf805f3cfe.zip"

# 4. PGO + BOLT + Hardware PMU Matrix: rust_1_99_1 vs rust_1_100_0 on n=1,000 real cc_warc_10k + wikimedia_full docs
LAST_HARNESS_EVAL_BIN=""
for tc in "${{RUST_TOOLCHAINS[@]}}"; do
  tc_slug="rust_${{tc//./_}}"
  LLVM_PROFDATA="$(resolve_llvm_profdata "${{tc}}")"
  for cpu in "${{TARGET_CPUS[@]}}"; do
    export RUSTUP_TOOLCHAIN="${{tc}}"
    export CARGO_PROFILE_RELEASE_LTO=fat
    export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
    TARGET_DIR="${{WORK_ROOT}}/target_v6_${{tc_slug}}_${{cpu}}"
    PGO_DIR="${{WORK_ROOT}}/pgo_v6_${{tc_slug}}_${{cpu}}"
    rm -rf "${{PGO_DIR}}" && mkdir -p "${{PGO_DIR}}"

    echo "[${{WAVE_ID}}] toolchain=${{tc_slug}} cpu=${{cpu}} PGO+BOLT+PMU sample_docs=${{SAMPLE_DOCS}}" >> "${{ARTIFACTS_DIR}}/raw/{wave_lower}_steps.log"

    # Stage 1: PGO profile-generate
    RUSTFLAGS="-Ctarget-cpu=${{cpu}} ${{EXTRA_RUSTFLAGS}} -Cprofile-generate=${{PGO_DIR}}" \\
      cargo build --manifest-path "${{BENCH_MANIFEST}}" --locked --release \\
        -p athena-harness -p athena-oracles --target-dir "${{TARGET_DIR}}"

    HARNESS_BIN="${{TARGET_DIR}}/release/athena-harness"
    ORACLES_BIN="${{TARGET_DIR}}/release/athena-oracles"
    [[ -x "${{HARNESS_BIN}}" ]] || {{ echo "FATAL: missing athena-harness binary" >&2; exit 1; }}
    [[ -x "${{ORACLES_BIN}}" ]] || {{ echo "FATAL: missing athena-oracles binary" >&2; exit 1; }}

    # Strict fail-closed PGO training on real staged Parquet shard (ZERO || true)
    LLVM_PROFILE_FILE="${{PGO_DIR}}/harness_cpu_%p_%m.profraw" \\
      "${{HARNESS_BIN}}" mode-cpu \\
        --input "${{CORPUS_INPUT_DIR}}" \\
        --max-docs "${{SAMPLE_DOCS}}" \\
        --macroblocks 2 \\
        --warmup-blocks 1 \\
        --cohort-id "${{WAVE_ID}}_pgo_train_${{tc_slug}}_${{cpu}}" \\
        --baseline athena_breakthrough_61a9cad \\
        --contenders candidate_v6_full,lol_html,html5gum,dom_smoothie,lexbor_pure \\
        --run-id "${{RUN_ID}}" \\
        --plane-id "${{PLANE_ID}}" \\
        --git-sha "${{GIT_SHA}}" \\
        --out-dir "${{WORK_ROOT}}/pgo_train_out_${{tc_slug}}_${{cpu}}" \\
        > "${{ARTIFACTS_DIR}}/raw/pgo_train_${{tc_slug}}_${{cpu}}.json"

    PROFRAW_FILES=()
    while IFS= read -r -d '' _pf; do
      PROFRAW_FILES+=("${{_pf}}")
    done < <(find "${{PGO_DIR}}" -maxdepth 1 -type f -name '*.profraw' -size +0c -print0 | sort -z)
    [[ "${{#PROFRAW_FILES[@]}}" -gt 0 ]] || {{ echo "FATAL: no non-empty PGO .profraw files in ${{PGO_DIR}}" >&2; exit 1; }}
    PGO_MERGED="${{PGO_DIR}}/merged.profdata"
    "${{LLVM_PROFDATA}}" merge -o "${{PGO_MERGED}}" "${{PROFRAW_FILES[@]}}"
    [[ -s "${{PGO_MERGED}}" ]] || {{ echo "FATAL: empty merged PGO profile ${{PGO_MERGED}}" >&2; exit 1; }}

    # Stage 2: PGO profile-use + emit-relocs for BOLT
    RUSTFLAGS="-Ctarget-cpu=${{cpu}} ${{EXTRA_RUSTFLAGS}} -Cprofile-use=${{PGO_MERGED}} -Cllvm-args=-pgo-warn-missing-function{pgo_emit_relocs_flag}" \\
      cargo build --manifest-path "${{BENCH_MANIFEST}}" --locked --release \\
        -p athena-harness -p athena-oracles --target-dir "${{TARGET_DIR}}"
{bolt_stage_block}
    CPU_OUT="${{WORK_ROOT}}/out_cpu_${{tc_slug}}_${{cpu}}"
    QUAL_OUT="${{WORK_ROOT}}/out_qual_${{tc_slug}}_${{cpu}}"
    rm -rf "${{CPU_OUT}}" "${{QUAL_OUT}}"
    mkdir -p "${{CPU_OUT}}" "${{QUAL_OUT}}"
{perf_run_block}
    "${{HARNESS_EVAL_BIN}}" mode-quality \\
      --input "${{CORPUS_INPUT_DIR}}" \\
      --max-docs "${{SAMPLE_DOCS}}" \\
      --run-id "${{RUN_ID}}" \\
      --plane-id "${{PLANE_ID}}" \\
      --git-sha "${{GIT_SHA}}" \\
      --out-dir "${{QUAL_OUT}}" \\
      > "${{ARTIFACTS_DIR}}/raw/mode_quality_${{tc_slug}}_${{cpu}}.json"

    "${{ORACLES_BIN}}" score \\
      --docs "${{CORPUS_INPUT_DIR}}" \\
      --outputs "${{QUAL_OUT}}/contender_outputs.parquet" \\
      --out "${{ARTIFACTS_DIR}}/parquet/oracle_score_rows_${{tc_slug}}_${{cpu}}.parquet" \\
      > "${{ARTIFACTS_DIR}}/raw/oracles_score_${{tc_slug}}_${{cpu}}.json"

    cp "${{CPU_OUT}}/timing_samples.parquet" "${{ARTIFACTS_DIR}}/parquet/timing_samples_${{tc_slug}}_${{cpu}}.parquet"
    cp "${{QUAL_OUT}}/contender_outputs.parquet" "${{ARTIFACTS_DIR}}/parquet/contender_outputs_${{tc_slug}}_${{cpu}}.parquet"
    LAST_HARNESS_EVAL_BIN="${{HARNESS_EVAL_BIN}}"
  done
done

# 5. Allocator FAF_end Matrix (system/glibc, alloc-jemalloc, alloc-mimalloc, alloc-snmalloc)
#    + Direct Kernel cgroups v2 PSI (memory.pressure, memory.peak, memory.events) at 128M / 256M / 512M + CPUQuota=50%
export RUSTUP_TOOLCHAIN="1.99.1"
echo "+memory +cpu" | sudo tee /sys/fs/cgroup/cgroup.subtree_control >/dev/null 2>&1 || true

for alloc_spec in "${{ALLOCATOR_SPECS[@]}}"; do
  alloc_slug="${{alloc_spec%%:*}}"
  alloc_feat="${{alloc_spec##*:}}"
  ALLOC_TARGET="${{WORK_ROOT}}/target_v6_alloc_${{alloc_slug}}"
  cargo build --manifest-path "${{BENCH_MANIFEST}}" --locked --release \\
    -p athena-harness --no-default-features --features "${{alloc_feat}}" \\
    --target-dir "${{ALLOC_TARGET}}"
  ALLOC_BIN="${{ALLOC_TARGET}}/release/athena-harness"
  [[ -x "${{ALLOC_BIN}}" ]] || {{ echo "FATAL: missing allocator binary for ${{alloc_feat}}" >&2; exit 1; }}

  ALLOC_OUT="${{WORK_ROOT}}/out_mem_${{alloc_slug}}"
  rm -rf "${{ALLOC_OUT}}" && mkdir -p "${{ALLOC_OUT}}"
  "${{ALLOC_BIN}}" mode-mem \\
    --input "${{CORPUS_INPUT_DIR}}" \\
    --max-docs "${{SAMPLE_DOCS}}" \\
    --contenders athena_breakthrough_61a9cad,candidate_v6_full,lexbor_pure \\
    --workload-id "${{WAVE_ID}}_faf_${{alloc_slug}}" \\
    --run-id "${{RUN_ID}}" \\
    --plane-id "${{PLANE_ID}}" \\
    --git-sha "${{GIT_SHA}}" \\
    --out-dir "${{ALLOC_OUT}}" \\
    > "${{ARTIFACTS_DIR}}/raw/mode_mem_faf_${{alloc_slug}}.json"
  cp "${{ALLOC_OUT}}/memory_samples.parquet" "${{ARTIFACTS_DIR}}/parquet/memory_samples_${{alloc_slug}}.parquet"

  for mem_mib in "${{CGROUP_MEM_MIBS[@]}}"; do
    CG_DIR="/sys/fs/cgroup/athena_v6_{wave_lower}_${{alloc_slug}}_${{mem_mib}}m_$$"
    MEM_EVENTS_FILE="${{ARTIFACTS_DIR}}/raw/cgroup_memory_events_${{alloc_slug}}_${{mem_mib}}m.txt"
    MEM_PSI_FILE="${{ARTIFACTS_DIR}}/raw/cgroup_memory_pressure_${{alloc_slug}}_${{mem_mib}}m.txt"
    MEM_PEAK_FILE="${{ARTIFACTS_DIR}}/raw/cgroup_memory_peak_${{alloc_slug}}_${{mem_mib}}m.txt"
    CPU_STAT_FILE="${{ARTIFACTS_DIR}}/raw/cgroup_cpu_stat_${{alloc_slug}}_${{mem_mib}}m.txt"
    CELL_OUT="${{WORK_ROOT}}/out_cg_${{alloc_slug}}_${{mem_mib}}m"
    rm -rf "${{CELL_OUT}}" "${{MEM_EVENTS_FILE}}" "${{MEM_PSI_FILE}}" "${{MEM_PEAK_FILE}}" "${{CPU_STAT_FILE}}"
    mkdir -p "${{CELL_OUT}}"

    if [[ -e "${{CG_DIR}}/cgroup.kill" ]]; then
      echo 1 | sudo tee "${{CG_DIR}}/cgroup.kill" >/dev/null 2>&1 || true
    fi
    sudo rmdir "${{CG_DIR}}" 2>/dev/null || true
    sudo mkdir -p "${{CG_DIR}}"
    test -f "${{CG_DIR}}/memory.max"
    echo "$((mem_mib * 1024 * 1024))" | sudo tee "${{CG_DIR}}/memory.max" >/dev/null
    echo "0" | sudo tee "${{CG_DIR}}/memory.swap.max" >/dev/null
    if [[ -e "${{CG_DIR}}/cpu.max" ]]; then
      echo "50000 100000" | sudo tee "${{CG_DIR}}/cpu.max" >/dev/null
    fi
    if [[ -e "${{CG_DIR}}/memory.oom.group" ]]; then
      echo "0" | sudo tee "${{CG_DIR}}/memory.oom.group" >/dev/null || true
    fi

    cell_rc=0
    sudo timeout --kill-after=15 "${{PER_CELL_SOAK_TIMEOUT_S}}" \\
      bash -c 'echo $$ > "$1/cgroup.procs" && shift && exec "$@"' _ "${{CG_DIR}}" \\
      "${{ALLOC_BIN}}" mode-mem \\
        --input "${{CORPUS_INPUT_DIR}}" \\
        --max-docs "${{SAMPLE_DOCS}}" \\
        --contenders athena_breakthrough_61a9cad,candidate_v6_full,lexbor_pure \\
        --workload-id "${{WAVE_ID}}_cg_${{alloc_slug}}_${{mem_mib}}m_cpu50" \\
        --run-id "${{RUN_ID}}" \\
        --plane-id "${{PLANE_ID}}" \\
        --git-sha "${{GIT_SHA}}" \\
        --out-dir "${{CELL_OUT}}" \\
        > "${{ARTIFACTS_DIR}}/raw/cgroup_mem_${{alloc_slug}}_${{mem_mib}}m.json" || cell_rc=$?

    if [[ -e "${{CG_DIR}}/cgroup.kill" ]]; then
      echo 1 | sudo tee "${{CG_DIR}}/cgroup.kill" >/dev/null 2>&1 || true
    fi
    sudo cat "${{CG_DIR}}/memory.events" > "${{MEM_EVENTS_FILE}}" 2>/dev/null || true
    sudo cat "${{CG_DIR}}/memory.pressure" > "${{MEM_PSI_FILE}}" 2>/dev/null || true
    sudo cat "${{CG_DIR}}/memory.peak" > "${{MEM_PEAK_FILE}}" 2>/dev/null || true
    sudo cat "${{CG_DIR}}/cpu.stat" > "${{CPU_STAT_FILE}}" 2>/dev/null || true
    sleep 0.2
    sudo rmdir "${{CG_DIR}}" 2>/dev/null || true

    if [[ -f "${{CELL_OUT}}/memory_samples.parquet" ]]; then
      cp "${{CELL_OUT}}/memory_samples.parquet" "${{ARTIFACTS_DIR}}/parquet/memory_samples_cg_${{alloc_slug}}_${{mem_mib}}m.parquet"
    fi

    python3 - "${{ARTIFACTS_DIR}}/raw/cgroup_psi_${{alloc_slug}}_${{mem_mib}}m.json" "${{alloc_slug}}" "${{alloc_feat}}" "${{mem_mib}}" "${{cell_rc}}" "${{MEM_EVENTS_FILE}}" "${{MEM_PSI_FILE}}" "${{MEM_PEAK_FILE}}" "${{CPU_STAT_FILE}}" <<'__PY_V6_PSI__'
import json
import sys
from pathlib import Path

out_path = Path(sys.argv[1])
alloc_slug = sys.argv[2]
alloc_feat = sys.argv[3]
mem_mib = int(sys.argv[4])
rc = int(sys.argv[5])
ev_txt = Path(sys.argv[6]).read_text(encoding="utf-8") if Path(sys.argv[6]).is_file() else ""
psi_txt = Path(sys.argv[7]).read_text(encoding="utf-8") if Path(sys.argv[7]).is_file() else ""
pk_txt = Path(sys.argv[8]).read_text(encoding="utf-8").strip() if Path(sys.argv[8]).is_file() else ""
cpu_txt = Path(sys.argv[9]).read_text(encoding="utf-8") if Path(sys.argv[9]).is_file() else ""

events: dict[str, int] = {{}}
for line in ev_txt.splitlines():
    parts = line.strip().split()
    if len(parts) == 2 and parts[1].isdigit():
        events[parts[0]] = int(parts[1])

cpu_stat: dict[str, int] = {{}}
for line in cpu_txt.splitlines():
    parts = line.strip().split()
    if len(parts) == 2 and parts[1].isdigit():
        cpu_stat[parts[0]] = int(parts[1])

pressure: dict[str, dict[str, float | int]] = {{}}
for line in psi_txt.splitlines():
    parts = line.strip().split()
    if parts and parts[0] in ("some", "full"):
        rec: dict[str, float | int] = {{}}
        for kv in parts[1:]:
            if "=" in kv:
                k, v = kv.split("=", 1)
                rec[k] = int(v) if k == "total" else float(v)
        pressure[parts[0]] = rec

oom_kill_count = events.get("oom_kill", 0)
peak_bytes = int(pk_txt) if pk_txt.isdigit() else 0
oom_killed = (rc == 134) or (rc == 137 and oom_kill_count > 0) or (oom_kill_count > 0)
timed_out = (rc == 124) or (rc == 137 and not oom_killed)

if rc != 0 and not oom_killed and rc not in (124, 134, 137):
    raise SystemExit(
        f"FATAL: unexpected cgroup cell failure alloc={{alloc_slug}} mem={{mem_mib}}MiB rc={{rc}} events={{events}}"
    )
if "some" not in pressure or "full" not in pressure:
    raise SystemExit(f"FATAL: missing cgroup v2 memory.pressure some/full for {{alloc_slug}} {{mem_mib}}MiB")

out_path.write_text(
    json.dumps(
        {{
            "cgroup_mode": "direct_cgroup_v2_leaf",
            "allocator_slug": alloc_slug,
            "allocator_feature": alloc_feat,
            "memory_max_mib": mem_mib,
            "memory_swap_max": 0,
            "cpu_quota": "50%",
            "cpu_max": "50000 100000",
            "exit_code": rc,
            "oom_killed": oom_killed,
            "timed_out": timed_out,
            "cgroup_oom_kill_count": oom_kill_count,
            "memory_peak_bytes": peak_bytes,
            "memory_peak_mib": round(peak_bytes / (1024 * 1024), 3),
            "memory_events": events,
            "memory_pressure": pressure,
            "cpu_stat": cpu_stat,
        }},
        indent=2,
        sort_keys=True,
    )
    + "\\n",
    encoding="utf-8",
)
__PY_V6_PSI__
  done
done

# 6. systemd-run CPUQuota=50% noisy-neighbor tail sweep on final PGO+BOLT athena-harness
CPU50_OUT="${{WORK_ROOT}}/out_cpuquota_50"
rm -rf "${{CPU50_OUT}}" && mkdir -p "${{CPU50_OUT}}"
sudo systemd-run --scope -p "CPUAccounting=yes" -p "CPUQuota=50%" \\
  "${{LAST_HARNESS_EVAL_BIN}}" mode-cpu \\
    --input "${{CORPUS_INPUT_DIR}}" \\
    --max-docs "${{SAMPLE_DOCS}}" \\
    --macroblocks 4 \\
    --warmup-blocks 1 \\
    --cohort-id "${{WAVE_ID}}_cpuquota_50pct" \\
    --baseline athena_breakthrough_61a9cad \\
    --contenders candidate_v6_full,lol_html,lexbor_pure \\
    --run-id "${{RUN_ID}}" \\
    --plane-id "${{PLANE_ID}}" \\
    --git-sha "${{GIT_SHA}}" \\
    --out-dir "${{CPU50_OUT}}" \\
    > "${{ARTIFACTS_DIR}}/raw/cpuquota_50pct_mode_cpu.json"
cp "${{CPU50_OUT}}/timing_samples.parquet" "${{ARTIFACTS_DIR}}/parquet/timing_samples_cpuquota_50pct.parquet"

emit_sha256_manifest
"""
    )


def render_w1v6_x86_c4_script(
    run_id: str,
    *,
    soak_timeout_s: int = 5400,
    sample_docs: int = V6_CORPUS_MIN_DOCS,
) -> str:
    """Render W1v6 c4-standard-16-lssd x86_64 Rust athena-harness + athena-oracles PMU/PGO+BOLT/FAF/cgroups-v2 script."""
    return _render_v6_cpu_mem_pmu_wave_script(
        wave_id="W1v6",
        arch="x86_64",
        machine_type="c4-standard-16-lssd",
        plane_id="plane3_gcp_c4_x86_64",
        perf_events=(
            "cycles,instructions,L1-dcache-loads,L1-dcache-load-misses,"
            "L1-icache-load-misses,l2_rqsts.references,l2_rqsts.miss,"
            "branches,branch-misses,dTLB-loads,dTLB-load-misses,iTLB-loads,iTLB-load-misses"
        ),
        pmu_hardware_expected=True,
        target_cpus=("x86-64-v3", "x86-64-v4"),
        extra_rustflags="",
        run_id=run_id,
        soak_timeout_s=soak_timeout_s,
        sample_docs=sample_docs,
    )


def render_w2v6_arm64_c4a_script(
    run_id: str,
    *,
    soak_timeout_s: int = 5400,
    sample_docs: int = V6_CORPUS_MIN_DOCS,
) -> str:
    """Render W2v6 c4a-standard-16-lssd ARM64 Axion Neoverse-V2 LSE Rust athena-harness + athena-oracles script."""
    return _render_v6_cpu_mem_pmu_wave_script(
        wave_id="W2v6",
        arch="arm64",
        machine_type="c4a-standard-16-lssd",
        plane_id="plane3_gcp_c4a_arm64",
        perf_events=(
            "cycles,instructions,L1-dcache-loads,L1-dcache-load-misses,"
            "L1-icache-load-misses,l2d_cache,l2d_cache_refill,"
            "branch-instructions,branch-misses,dTLB-loads,dTLB-load-misses,iTLB-loads,iTLB-load-misses"
        ),
        pmu_hardware_expected=True,
        target_cpus=("neoverse-v2",),
        extra_rustflags="-Ctarget-feature=+lse",
        run_id=run_id,
        soak_timeout_s=soak_timeout_s,
        sample_docs=sample_docs,
    )


def render_w2b_v6_x86_n4_script(
    run_id: str,
    *,
    soak_timeout_s: int = 5400,
    sample_docs: int = V6_CORPUS_MIN_DOCS,
) -> str:
    """Render W2b_v6 n4-standard-16 x86_64 Rust athena-harness + athena-oracles script (no LSSD)."""
    return _render_v6_cpu_mem_pmu_wave_script(
        wave_id="W2b_v6",
        arch="x86_64",
        machine_type="n4-standard-16",
        plane_id="plane3_gcp_n4_x86_64",
        perf_events=(
            "cycles,instructions,L1-dcache-loads,L1-dcache-load-misses,"
            "branches,branch-misses,dTLB-loads,dTLB-load-misses"
        ),
        pmu_hardware_expected=False,
        target_cpus=("x86-64-v3", "x86-64-v4"),
        extra_rustflags="",
        run_id=run_id,
        soak_timeout_s=soak_timeout_s,
        sample_docs=sample_docs,
    )


def _render_v6_two_vm_sut_script(
    wave_id: str,
    arch: str,
    machine_type: str,
    plane_id: str,
    run_id: str,
) -> str:
    """Render 2-phase (start/stop) v6 SUT daemon script for W3v6 (x86_64) & W4v6 (ARM64)."""
    return (
        _common_lssd_mount_prelude()
        + _debian13_rustup_bootstrap_snippet(install_bolt=False, toolchains=("1.99.1",))
        + f"""
RUN_ID={shlex.quote(run_id)}
WAVE_ID={shlex.quote(wave_id)}
PLANE_ID={shlex.quote(plane_id)}
SUT_PHASE="${{SUT_PHASE:-start}}"
SUT_PORT="${{SUT_PORT:-18080}}"
MCP_PORT="${{MCP_PORT:-18081}}"
MCP_INNER_PORT="${{MCP_INNER_PORT:-18082}}"
MCP_V6_HTTP_PORT="${{MCP_V6_HTTP_PORT:-18083}}"
H2_PID_FILE="/var/tmp/athena_v6_sut_h2_${{WAVE_ID}}.pid"
MCP_PID_FILE="/var/tmp/athena_v6_sut_mcp_${{WAVE_ID}}.pid"
MCP_TLS_PID_FILE="/var/tmp/athena_v6_sut_mcp_tls_${{WAVE_ID}}.pid"
MCP_V6_HTTP_PID_FILE="/var/tmp/athena_v6_sut_mcp_http_${{WAVE_ID}}.pid"
TLS_DIR="/var/tmp/athena_v6_sut_tls"
TOKEN_FILE="/var/tmp/.athena_l03_token"

detect_primary_nic() {{
  local detected
  detected="$(ip -o -4 route show to default | awk '{{for(i=1;i<=NF;i++) if($i=="dev"){{print $(i+1); exit}}}}')"
  if [[ -z "${{detected}}" ]]; then
    detected="$(ip -o link show | awk -F': ' '$2 != "lo" {{print $2; exit}}')"
  fi
  [[ -n "${{detected}}" ]] || {{ echo "FATAL: unable to detect primary VPC NIC" >&2; return 1; }}
  echo "${{detected}}"
}}

detect_nic_ipv4() {{
  local nic="$1"
  local ip4
  ip4="$(ip -o -4 addr show dev "${{nic}}" | awk '{{print $4}}' | cut -d/ -f1 | head -n1)"
  [[ -n "${{ip4}}" ]] || {{ echo "FATAL: unable to detect VPC IPv4 on ${{nic}}" >&2; return 1; }}
  echo "${{ip4}}"
}}

start_sut_daemon() {{
  mount_lssd
  if mountpoint -q /mnt/lssd 2>/dev/null; then
    WORK_ROOT="/mnt/lssd"
  else
    WORK_ROOT="/var/tmp/athena_v6_work"
    mkdir -p "${{WORK_ROOT}}"
  fi
  WORK_SRC="${{WORK_ROOT}}/athena"

  bootstrap_debian13_rust_env

  if [[ -z "${{ATHENA_L03_AUTH_TOKEN:-}}" && -f "${{TOKEN_FILE}}" ]]; then
    chmod 0600 "${{TOKEN_FILE}}"
    ATHENA_L03_AUTH_TOKEN="$(tr -d '\\r\\n' < "${{TOKEN_FILE}}")"
  fi
  MCP_AUTH_TOKEN="${{ATHENA_L03_AUTH_TOKEN:?FATAL: ATHENA_L03_AUTH_TOKEN must be set (fail-closed)}}"

  NIC="$(detect_primary_nic)"
  SUT_BIND_IP="$(detect_nic_ipv4 "${{NIC}}")"
  ip -j addr show dev "${{NIC}}" > "${{ARTIFACTS_DIR}}/raw/nic_addr.json" || true
  ip -s -j link show dev "${{NIC}}" > "${{ARTIFACTS_DIR}}/raw/nic_stats_before.json" || true

  if [[ -d "${{REPO_DIR}}" && ! -d "${{WORK_SRC}}" ]]; then
    mkdir -p "${{WORK_SRC}}"
    cp -a "${{REPO_DIR}}/." "${{WORK_SRC}}/"
  fi
  BENCH_MANIFEST="${{WORK_SRC}}/athena-bench-rs/Cargo.toml"
  H2_MANIFEST="${{WORK_SRC}}/cloud_experiments/h2_torture_origin/Cargo.toml"
  MCP_MANIFEST="${{WORK_SRC}}/cloud_experiments/mcp_sdk/rust/Cargo.toml"
  [[ -f "${{WORK_SRC}}/Cargo.toml" ]] || {{ echo "FATAL: missing ${{WORK_SRC}}/Cargo.toml" >&2; exit 1; }}
  [[ -f "${{BENCH_MANIFEST}}" ]] || {{ echo "FATAL: missing ${{BENCH_MANIFEST}}" >&2; exit 1; }}
  [[ -f "${{H2_MANIFEST}}" ]] || {{ echo "FATAL: missing ${{H2_MANIFEST}}" >&2; exit 1; }}
  [[ -f "${{MCP_MANIFEST}}" ]] || {{ echo "FATAL: missing ${{MCP_MANIFEST}}" >&2; exit 1; }}
"""
        + _render_v6_src_immutability_snippet(wave_id)
        + f"""
  export RUSTUP_TOOLCHAIN="1.99.1"
  cargo build --manifest-path "${{BENCH_MANIFEST}}" --locked --release -p athena-loadgen --target-dir "${{WORK_ROOT}}/target_v6_sut"
  cargo build --manifest-path "${{WORK_SRC}}/Cargo.toml" --release --features research-probes --bin core_probe
  cargo build --manifest-path "${{H2_MANIFEST}}" --release
  cargo build --manifest-path "${{MCP_MANIFEST}}" --release

  CORE_PROBE_BIN="${{WORK_SRC}}/target/release/core_probe"
  H2_BIN="${{WORK_SRC}}/cloud_experiments/h2_torture_origin/target/release/h2_torture_origin"
  MCP_BIN="${{WORK_SRC}}/cloud_experiments/mcp_sdk/rust/target/release/athena-mcp-rust-fixture"
  [[ -x "${{H2_BIN}}" ]] || {{ echo "FATAL: h2_torture_origin missing at ${{H2_BIN}}" >&2; exit 1; }}
  [[ -x "${{MCP_BIN}}" ]] || {{ echo "FATAL: athena-mcp-rust-fixture missing at ${{MCP_BIN}}" >&2; exit 1; }}

  rm -rf "${{TLS_DIR}}"
  mkdir -p "${{TLS_DIR}}"
  chmod 0700 "${{TLS_DIR}}"
  (
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes \\
      -keyout "${{TLS_DIR}}/sut_ca.key" -out "${{TLS_DIR}}/sut_ca.pem" \\
      -days 1 -subj "/CN=AthenaPlane3V6SUTCA-${{RUN_ID}}" \\
      -addext "basicConstraints=critical,CA:TRUE" \\
      -addext "keyUsage=critical,keyCertSign,cRLSign"
    cat > "${{TLS_DIR}}/leaf_ext.cnf" <<EXTEOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:origin.athena.test,DNS:localhost,IP:${{SUT_BIND_IP}},IP:127.0.0.1
EXTEOF
    openssl req -newkey rsa:2048 -nodes \\
      -keyout "${{TLS_DIR}}/sut_key.pem" -out "${{TLS_DIR}}/sut_leaf.csr" \\
      -subj "/CN=origin.athena.test"
    openssl x509 -req -in "${{TLS_DIR}}/sut_leaf.csr" \\
      -CA "${{TLS_DIR}}/sut_ca.pem" -CAkey "${{TLS_DIR}}/sut_ca.key" -CAcreateserial \\
      -out "${{TLS_DIR}}/sut_cert.pem" -days 1 -extfile "${{TLS_DIR}}/leaf_ext.cnf"
  )
  chmod 0644 "${{TLS_DIR}}/sut_ca.pem" "${{TLS_DIR}}/sut_cert.pem"
  chmod 0600 "${{TLS_DIR}}/sut_ca.key" "${{TLS_DIR}}/sut_key.pem"
  cp "${{TLS_DIR}}/sut_ca.pem" "${{ARTIFACTS_DIR}}/raw/sut_ca.pem"

  cat > "${{ARTIFACTS_DIR}}/raw/${{WAVE_ID}}_sut_plan.json" <<EOF
{{
  "run_id": "${{RUN_ID}}",
  "wave_id": "{wave_id}",
  "suite": "athena-v6",
  "plane_id": "{plane_id}",
  "role": "sut",
  "arch": "{arch}",
  "machine_type": "{machine_type}",
  "nic": "${{NIC}}",
  "sut_bind_ip": "${{SUT_BIND_IP}}",
  "sut_port": ${{SUT_PORT}},
  "mcp_tls_port": ${{MCP_PORT}},
  "mcp_v6_http_port": ${{MCP_V6_HTTP_PORT}},
  "sut_daemons": ["h2_torture_origin", "athena-mcp-rust-fixture", "vpc_mcp_v6_http_responder"],
  "tls_enabled": true
}}
EOF

  ulimit -n 65536 2>/dev/null || true

  nohup "${{H2_BIN}}" \\
    --bind "${{SUT_BIND_IP}}:${{SUT_PORT}}" \\
    --ca-pem "${{TLS_DIR}}/sut_ca.pem" \\
    --cert-pem "${{TLS_DIR}}/sut_cert.pem" \\
    --key-pem "${{TLS_DIR}}/sut_key.pem" \\
    --alpn "h2,http/1.1" --wire-mode auto \\
    </dev/null > "${{ARTIFACTS_DIR}}/raw/h2_origin.log" \\
    2> "${{ARTIFACTS_DIR}}/raw/h2_origin.err.log" &
  echo $! > "${{H2_PID_FILE}}"

  nohup env \\
    ATHENA_MCP_BIND_HOST="127.0.0.1" \\
    ATHENA_MCP_ALLOWED_ORIGINS="https://${{SUT_BIND_IP}}:${{MCP_PORT}},http://${{SUT_BIND_IP}}:${{MCP_PORT}},http://127.0.0.1:${{MCP_INNER_PORT}}" \\
    ATHENA_MCP_PERSISTENT_MAX_CONCURRENCY="512" \\
    ATHENA_MCP_MAX_INFLIGHT="64" \\
    ATHENA_MCP_HEADER_TIMEOUT_MS="15000" \\
    ATHENA_L03_AUTH_TOKEN="${{MCP_AUTH_TOKEN}}" \\
    ATHENA_CORE_PROBE_BIN="${{CORE_PROBE_BIN}}" \\
    "${{MCP_BIN}}" http-persistent "${{MCP_INNER_PORT}}" \\
    </dev/null > "${{ARTIFACTS_DIR}}/raw/mcp_rust_fixture.log" \\
    2> "${{ARTIFACTS_DIR}}/raw/mcp_rust_fixture.err.log" &
  echo $! > "${{MCP_PID_FILE}}"

  cat > /var/tmp/athena_v6_mcp_tls_proxy.py <<'__PY_V6_TLS_PROXY__'
import asyncio
import ssl
import sys

bind_ip, listen_port, backend_port, cert_path, key_path = (
    sys.argv[1],
    int(sys.argv[2]),
    int(sys.argv[3]),
    sys.argv[4],
    sys.argv[5],
)


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def handle(c_reader: asyncio.StreamReader, c_writer: asyncio.StreamWriter) -> None:
    try:
        b_reader, b_writer = await asyncio.open_connection("127.0.0.1", backend_port)
    except Exception:
        c_writer.close()
        return
    await asyncio.gather(pipe(c_reader, b_writer), pipe(b_reader, c_writer))


async def main() -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    srv = await asyncio.start_server(handle, host=bind_ip, port=listen_port, ssl=ctx)
    async with srv:
        await srv.serve_forever()


asyncio.run(main())
__PY_V6_TLS_PROXY__

  nohup python3 /var/tmp/athena_v6_mcp_tls_proxy.py \\
    "${{SUT_BIND_IP}}" "${{MCP_PORT}}" "${{MCP_INNER_PORT}}" \\
    "${{TLS_DIR}}/sut_cert.pem" "${{TLS_DIR}}/sut_key.pem" \\
    > "${{ARTIFACTS_DIR}}/raw/mcp_tls_proxy.log" 2>&1 < /dev/null &
  echo $! > "${{MCP_TLS_PID_FILE}}"

  # Private-VPC HTTP/1.1 MCP-v6 responder matching athena-loadgen suite-c7 protocol (2026-07-28)
  cat > /var/tmp/athena_v6_mcp_http_target.py <<'__PY_V6_MCP_HTTP__'
import asyncio
import json
import sys

bind_ip = sys.argv[1]
listen_port = int(sys.argv[2])

inflight: dict[tuple[str, str], tuple[str, asyncio.Event]] = {{}}
session_seq = 0
stats = {{
    "total_calls": 0,
    "cancelled_rpcs": 0,
    "cross_tenant_cancel_rejections": 0,
}}


def _build_http_response(status: int, reason: str, payload: dict, extra_headers: dict[str, str] | None = None) -> bytes:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    lines = [
        f"HTTP/1.1 {{status}} {{reason}}",
        "Content-Type: application/json",
        f"Content-Length: {{len(body)}}",
        "Connection: close",
    ]
    if extra_headers:
        for k, v in extra_headers.items():
            lines.append(f"{{k}}: {{v}}")
    return ("\\r\\n".join(lines) + "\\r\\n\\r\\n").encode("utf-8") + body


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    global session_seq
    try:
        header_blob = await asyncio.wait_for(reader.readuntil(b"\\r\\n\\r\\n"), timeout=10.0)
        head_lines = header_blob.decode("latin-1").split("\\r\\n")
        req_parts = head_lines[0].split()
        if len(req_parts) < 2:
            writer.write(_build_http_response(400, "Bad Request", {{"error": "malformed"}}))
            await writer.drain()
            return
        method, path = req_parts[0], req_parts[1]
        headers: dict[str, str] = {{}}
        for ln in head_lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        content_len = int(headers.get("content-length", "0"))
        body_bytes = await asyncio.wait_for(reader.readexactly(content_len), timeout=10.0) if content_len > 0 else b""

        if method == "GET" and path == "/health":
            writer.write(_build_http_response(200, "OK", {{"status": "ok", "protocolVersion": "2026-07-28", **stats}}))
            await writer.drain()
            return

        if method != "POST" or path != "/mcp":
            writer.write(_build_http_response(404, "Not Found", {{"error": "not_found"}}))
            await writer.drain()
            return

        msg = json.loads(body_bytes.decode("utf-8")) if body_bytes else {{}}
        rpc_method = str(msg.get("method", ""))
        rpc_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {{}}
        sid = headers.get("mcp-session-id")

        if rpc_method == "initialize":
            session_seq += 1
            new_sid = f"vpc-v6-sess-{{session_seq}}"
            writer.write(
                _build_http_response(
                    200,
                    "OK",
                    {{
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {{
                            "protocolVersion": "2026-07-28",
                            "serverInfo": {{"name": "athena-v6-vpc-sut-mcp", "version": "0.1.0"}},
                            "capabilities": {{"tools": {{}}}},
                        }},
                    }},
                    extra_headers={{"mcp-session-id": new_sid}},
                )
            )
            await writer.drain()
            return

        if rpc_method == "notifications/cancelled":
            req_id = str(params.get("requestId", ""))
            tenant_id = str(params.get("tenant_id", "tenant-default"))
            key = (sid or "", req_id)
            entry = inflight.get(key)
            if entry is not None:
                owner_tenant, ev = entry
                if owner_tenant != tenant_id:
                    stats["cross_tenant_cancel_rejections"] += 1
                    writer.write(
                        _build_http_response(
                            403,
                            "Forbidden",
                            {{"jsonrpc": "2.0", "error": {{"code": -32003, "message": "CROSS_TENANT_CANCEL_FORBIDDEN"}}}},
                            extra_headers={{"mcp-session-id": sid}} if sid else None,
                        )
                    )
                    await writer.drain()
                    return
                ev.set()
                stats["cancelled_rpcs"] += 1
                writer.write(
                    _build_http_response(
                        202,
                        "Accepted",
                        {{"status": "cancelled"}},
                        extra_headers={{"mcp-session-id": sid}} if sid else None,
                    )
                )
                await writer.drain()
                return
            writer.write(
                _build_http_response(
                    202,
                    "Accepted",
                    {{"status": "not_found_or_completed"}},
                    extra_headers={{"mcp-session-id": sid}} if sid else None,
                )
            )
            await writer.drain()
            return

        if rpc_method == "tools/call":
            stats["total_calls"] += 1
            args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {{}}
            fixture_case = str(args.get("fixture_case", "short"))
            tenant_id = str(args.get("tenant_id", "tenant-default"))
            extra = {{"mcp-session-id": sid}} if sid else None
            if fixture_case == "slow_cancel":
                key = (sid or "", str(rpc_id))
                ev = asyncio.Event()
                inflight[key] = (tenant_id, ev)
                cancelled = False
                try:
                    await asyncio.wait_for(ev.wait(), timeout=2.0)
                    cancelled = True
                except asyncio.TimeoutError:
                    cancelled = False
                finally:
                    inflight.pop(key, None)
                if cancelled:
                    payload = {{"jsonrpc": "2.0", "id": rpc_id, "error": {{"code": -32800, "message": "REQUEST_CANCELLED"}}}}
                else:
                    payload = {{"jsonrpc": "2.0", "id": rpc_id, "result": {{"content": [{{"type": "text", "text": f"ok:{{fixture_case}}"}}], "isError": False}}}}
                writer.write(_build_http_response(200, "OK", payload, extra_headers=extra))
                await writer.drain()
                return

            writer.write(
                _build_http_response(
                    200,
                    "OK",
                    {{"jsonrpc": "2.0", "id": rpc_id, "result": {{"content": [{{"type": "text", "text": f"ok:{{fixture_case}}"}}], "isError": False}}}},
                    extra_headers=extra,
                )
            )
            await writer.drain()
            return

        writer.write(
            _build_http_response(
                200,
                "OK",
                {{"jsonrpc": "2.0", "id": rpc_id, "error": {{"code": -32601, "message": "method not found"}}}},
            )
        )
        await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def main() -> None:
    srv = await asyncio.start_server(handle_client, host=bind_ip, port=listen_port, backlog=1024)
    async with srv:
        await srv.serve_forever()


asyncio.run(main())
__PY_V6_MCP_HTTP__

  nohup python3 /var/tmp/athena_v6_mcp_http_target.py "${{SUT_BIND_IP}}" "${{MCP_V6_HTTP_PORT}}" \\
    > "${{ARTIFACTS_DIR}}/raw/mcp_v6_http_target.log" 2>&1 < /dev/null &
  echo $! > "${{MCP_V6_HTTP_PID_FILE}}"

  READY=0
  for _ in $(seq 1 30); do
    if python3 -c "import socket,ssl,urllib.request; ctx=ssl.create_default_context(cafile='${{TLS_DIR}}/sut_ca.pem'); s1=socket.create_connection(('${{SUT_BIND_IP}}', int('${{SUT_PORT}}')), 2); t1=ctx.wrap_socket(s1, server_hostname='origin.athena.test'); t1.close(); s2=socket.create_connection(('${{SUT_BIND_IP}}', int('${{MCP_PORT}}')), 2); t2=ctx.wrap_socket(s2, server_hostname='${{SUT_BIND_IP}}'); t2.close(); r=urllib.request.urlopen('http://${{SUT_BIND_IP}}:${{MCP_V6_HTTP_PORT}}/health', timeout=2); assert r.status==200" 2>/dev/null; then
      READY=1
      break
    fi
    sleep 1
  done
  if [[ "${{READY}}" -ne 1 ]]; then
    echo "FATAL: v6 SUT daemons failed readiness check" >&2
    tail -n 25 "${{ARTIFACTS_DIR}}/raw/h2_origin.err.log" "${{ARTIFACTS_DIR}}/raw/mcp_rust_fixture.err.log" "${{ARTIFACTS_DIR}}/raw/mcp_tls_proxy.log" "${{ARTIFACTS_DIR}}/raw/mcp_v6_http_target.log" >&2 || true
    exit 1
  fi
  echo "[${{WAVE_ID}}] v6 SUT daemons ready on ${{SUT_BIND_IP}}:${{SUT_PORT}},:${{MCP_PORT}},:${{MCP_V6_HTTP_PORT}}" >> "${{ARTIFACTS_DIR}}/raw/sut_steps.log"
}}

stop_sut_daemon() {{
  NIC="$(detect_primary_nic || true)"
  if [[ -n "${{NIC}}" ]]; then
    ip -s -j link show dev "${{NIC}}" > "${{ARTIFACTS_DIR}}/raw/nic_stats_after.json" || true
  fi
  for pf in "${{MCP_V6_HTTP_PID_FILE}}" "${{MCP_TLS_PID_FILE}}" "${{MCP_PID_FILE}}" "${{H2_PID_FILE}}"; do
    if [[ -f "${{pf}}" ]]; then
      pid="$(cat "${{pf}}")"
      if kill -0 "${{pid}}" 2>/dev/null; then
        kill -TERM "${{pid}}" 2>/dev/null || true
        sleep 1
        kill -KILL "${{pid}}" 2>/dev/null || true
      fi
      rm -f "${{pf}}"
    fi
  done
  rm -f "${{TOKEN_FILE}}" /var/tmp/athena_v6_mcp_tls_proxy.py /var/tmp/athena_v6_mcp_http_target.py
  emit_sha256_manifest
}}

case "${{SUT_PHASE}}" in
  start) start_sut_daemon ;;
  stop) stop_sut_daemon ;;
  *) echo "FATAL: unknown SUT_PHASE=${{SUT_PHASE}}" >&2; exit 1 ;;
esac
"""
    )


def _render_v6_two_vm_loadgen_script(
    wave_id: str,
    sut_arch: str,
    plane_id: str,
    sut_plane_id: str,
    run_id: str,
    *,
    c2_arrivals: int = V6_C2_MIN_ARRIVALS,
) -> str:
    """Render pure-Rust `athena-loadgen` Load-Gen script for W3v6 (x86_64) & W4v6 (ARM64)."""
    if c2_arrivals < V6_C2_MIN_ARRIVALS:
        raise SpecValidationError(
            f"Wave {wave_id} c2_arrivals={c2_arrivals} below mandatory v6 minimum {V6_C2_MIN_ARRIVALS}."
        )
    sessions_bash = " ".join(str(s) for s in V6_MCP_SESSION_SWEEP)
    return (
        _common_lssd_mount_prelude()
        + _debian13_rustup_bootstrap_snippet(install_bolt=False, toolchains=("1.99.1",))
        + f"""
RUN_ID={shlex.quote(run_id)}
WAVE_ID={shlex.quote(wave_id)}
PLANE_ID={shlex.quote(plane_id)}
C2_ARRIVALS={int(c2_arrivals)}
SUT_INTERNAL_IP="${{SUT_INTERNAL_IP:?FATAL: SUT_INTERNAL_IP must be set by orchestrator}}"
SUT_PORT="${{SUT_PORT:-18080}}"
MCP_PORT="${{MCP_PORT:-18081}}"
MCP_V6_HTTP_PORT="${{MCP_V6_HTTP_PORT:-18083}}"
SUT_CA_PEM_PATH="${{SUT_CA_PEM_PATH:-/var/tmp/athena_sut_ca.pem}}"
TOKEN_FILE="/var/tmp/.athena_l03_token"

mount_lssd
if mountpoint -q /mnt/lssd 2>/dev/null; then
  WORK_ROOT="/mnt/lssd"
else
  WORK_ROOT="/var/tmp/athena_v6_work"
  mkdir -p "${{WORK_ROOT}}"
fi
WORK_SRC="${{WORK_ROOT}}/athena"

bootstrap_debian13_rust_env

if [[ -z "${{ATHENA_L03_AUTH_TOKEN:-}}" && -f "${{TOKEN_FILE}}" ]]; then
  chmod 0600 "${{TOKEN_FILE}}"
  ATHENA_L03_AUTH_TOKEN="$(tr -d '\\r\\n' < "${{TOKEN_FILE}}")"
fi
MCP_AUTH_TOKEN="${{ATHENA_L03_AUTH_TOKEN:?FATAL: ATHENA_L03_AUTH_TOKEN must be set (fail-closed)}}"
[[ -s "${{SUT_CA_PEM_PATH}}" ]] || {{ echo "FATAL: missing SUT CA PEM at ${{SUT_CA_PEM_PATH}}" >&2; exit 1; }}

if [[ -d "${{REPO_DIR}}" && ! -d "${{WORK_SRC}}" ]]; then
  mkdir -p "${{WORK_SRC}}"
  cp -a "${{REPO_DIR}}/." "${{WORK_SRC}}/"
fi
BENCH_MANIFEST="${{WORK_SRC}}/athena-bench-rs/Cargo.toml"
[[ -f "${{BENCH_MANIFEST}}" ]] || {{ echo "FATAL: missing ${{BENCH_MANIFEST}}" >&2; exit 1; }}
"""
        + _render_v6_src_immutability_snippet(wave_id)
        + f"""
GIT_SHA="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["git_sha"])' "${{ARTIFACTS_DIR}}/raw/src_immutability_receipt.json")"
if [[ ! "${{GIT_SHA}}" =~ ^[0-9a-f]{{7,40}}$ ]]; then
  GIT_SHA={shlex.quote(PHASE_A_FROZEN_SHA)}
fi

# Build pure-Rust athena-loadgen (zero Python loadgen / zero GIL jitter)
export RUSTUP_TOOLCHAIN="1.99.1"
LOADGEN_TARGET="${{WORK_ROOT}}/target_v6_loadgen"
cargo build --manifest-path "${{BENCH_MANIFEST}}" --locked --release \\
  -p athena-loadgen --target-dir "${{LOADGEN_TARGET}}"
LOADGEN_BIN="${{LOADGEN_TARGET}}/release/athena-loadgen"
[[ -x "${{LOADGEN_BIN}}" ]] || {{ echo "FATAL: missing athena-loadgen binary at ${{LOADGEN_BIN}}" >&2; exit 1; }}

detect_primary_nic() {{
  local detected
  detected="$(ip -o -4 route get "${{SUT_INTERNAL_IP}}" 2>/dev/null | awk '{{for(i=1;i<=NF;i++) if($i=="dev"){{print $(i+1); exit}}}}')"
  if [[ -z "${{detected}}" ]]; then
    detected="$(ip -o -4 route show to default | awk '{{for(i=1;i<=NF;i++) if($i=="dev"){{print $(i+1); exit}}}}')"
  fi
  if [[ -z "${{detected}}" ]]; then
    detected="$(ip -o link show | awk -F': ' '$2 != "lo" {{print $2; exit}}')"
  fi
  [[ -n "${{detected}}" ]] || {{ echo "FATAL: unable to detect primary VPC NIC" >&2; return 1; }}
  echo "${{detected}}"
}}

NIC="$(detect_primary_nic)"
cleanup_tc() {{
  sudo tc qdisc del dev "${{NIC}}" root 2>/dev/null || true
}}
trap cleanup_tc EXIT

# Verify SUT TLS & VPC MCP-v6 reachability before running load suites
SUT_REACHABLE=0
for _ in $(seq 1 30); do
  if python3 -c "import socket,ssl,urllib.request; ctx=ssl.create_default_context(cafile='${{SUT_CA_PEM_PATH}}'); s1=socket.create_connection(('${{SUT_INTERNAL_IP}}', int('${{SUT_PORT}}')), 2); t1=ctx.wrap_socket(s1, server_hostname='origin.athena.test'); t1.close(); s2=socket.create_connection(('${{SUT_INTERNAL_IP}}', int('${{MCP_PORT}}')), 2); t2=ctx.wrap_socket(s2, server_hostname='${{SUT_INTERNAL_IP}}'); t2.close(); r=urllib.request.urlopen('http://${{SUT_INTERNAL_IP}}:${{MCP_V6_HTTP_PORT}}/health', timeout=2); assert r.status==200" 2>/dev/null; then
    SUT_REACHABLE=1
    break
  fi
  sleep 1
done
[[ "${{SUT_REACHABLE}}" -eq 1 ]] || {{
  echo "FATAL: SUT ${{SUT_INTERNAL_IP}}:${{SUT_PORT}}/:${{MCP_PORT}}/:${{MCP_V6_HTTP_PORT}} unreachable from Load-Gen" >&2
  exit 1
}}

# Disable TSO/GSO offloads so TBF never drops 64KiB super-packets; every burst >= 256kb
sudo ethtool -K "${{NIC}}" tso off gso off

WAN_PROFILES=(
  "wan_1ms|delay 1ms 0.2ms loss gemodel 0.01% 50% 0% 0%|rate 10gbit burst 1mb latency 20ms"
  "wan_40ms|delay 40ms 4ms distribution normal loss gemodel 0.25% 25% 10% 0.05%|rate 500mbit burst 512kb latency 100ms"
  "wan_180ms|delay 180ms 18ms distribution normal loss gemodel 2.0% 20% 25% 0.2%|rate 100mbit burst 256kb latency 400ms"
)
MCP_SESSIONS=({sessions_bash})

setup_happy_eyeballs_netns() {{
  sudo ip netns del athena_he_client 2>/dev/null || true
  sudo ip netns del athena_he_server 2>/dev/null || true
  sudo ip netns add athena_he_client
  sudo ip netns add athena_he_server
  sudo ip link add veth_he_c type veth peer name veth_he_s
  sudo ip link set veth_he_c netns athena_he_client
  sudo ip link set veth_he_s netns athena_he_server
  sudo ip -n athena_he_client link set lo up
  sudo ip -n athena_he_server link set lo up
  sudo ip -n athena_he_client link set veth_he_c up
  sudo ip -n athena_he_server link set veth_he_s up
  sudo ip -n athena_he_client addr add 198.18.0.2/24 dev veth_he_c
  sudo ip -n athena_he_client addr add fd00:72:4845::2/64 dev veth_he_c nodad
  sudo ip -n athena_he_server addr add 198.18.0.1/24 dev veth_he_s
  sudo ip -n athena_he_server addr add fd00:72:4845::1/64 dev veth_he_s nodad
  sudo ip netns exec athena_he_client ping -c 1 -W 2 198.18.0.1 > "${{ARTIFACTS_DIR}}/raw/he_v4_ping.txt"
  sudo ip netns exec athena_he_client ping -6 -c 1 -W 2 fd00:72:4845::1 > "${{ARTIFACTS_DIR}}/raw/he_v6_ping.txt"
}}

cat > "${{ARTIFACTS_DIR}}/raw/${{WAVE_ID}}_loadgen_plan.json" <<EOF
{{
  "run_id": "${{RUN_ID}}",
  "wave_id": "{wave_id}",
  "suite": "athena-v6",
  "plane_id": "{plane_id}",
  "sut_plane_id": "{sut_plane_id}",
  "role": "loadgen",
  "loadgen_engine": "athena-loadgen-rust-v6",
  "sut_arch": "{sut_arch}",
  "sut_internal_ip": "${{SUT_INTERNAL_IP}}",
  "sut_port": ${{SUT_PORT}},
  "mcp_tls_port": ${{MCP_PORT}},
  "mcp_v6_http_port": ${{MCP_V6_HTTP_PORT}},
  "nic": "${{NIC}}",
  "tc_filter_scope": "sut_dst_only_prio_band_1_3",
  "tso_gso_disabled": true,
  "min_tbf_burst": "256kb",
  "c2_arrivals": ${{C2_ARRIVALS}},
  "c2_arrival_models": ["poisson", "hawkes"],
  "c2_singleflight_paired": true,
  "protocol_matrix": ["h1", "h2", "quic_h3", "aws_lc_rs_vs_ring", "etag_304", "accept_text_markdown"],
  "netem_profiles_ms": [1, 40, 180],
  "c7_mcp_sessions": [1, 4, 16, 64, 128, 256, 512],
  "suite_c8_watchdog": true,
  "suite_c9_zero_bypass": true
}}
EOF

setup_happy_eyeballs_netns
ulimit -n 65536 2>/dev/null || true

LG_COMMON=(--run-id "${{RUN_ID}}" --plane-id "${{PLANE_ID}}" --git-sha "${{GIT_SHA}}" --epistemic-tag "[MEASURE]")

# 1. Pure-Rust open-loop Suite C2: 200k Poisson + 200k Hawkes (paired baseline vs detached SingleFlight survival)
"${{LOADGEN_BIN}}" "${{LG_COMMON[@]}}" suite-c2 \\
  --arrivals "${{C2_ARRIVALS}}" --rate-rps 250000 \\
  --out-parquet "${{ARTIFACTS_DIR}}/parquet/network_samples_c2_poisson.parquet" \\
  > "${{ARTIFACTS_DIR}}/raw/suite_c2_poisson.json"

"${{LOADGEN_BIN}}" "${{LG_COMMON[@]}}" suite-c2 \\
  --arrivals "${{C2_ARRIVALS}}" --rate-rps 250000 --hawkes \\
  --out-parquet "${{ARTIFACTS_DIR}}/parquet/network_samples_c2_hawkes.parquet" \\
  > "${{ARTIFACTS_DIR}}/raw/suite_c2_hawkes.json"

# 2. Protocol Matrix: H1 / H2 / QUIC-H3, aws-lc-rs vs ring, 304 Not Modified, Accept: text/markdown
"${{LOADGEN_BIN}}" "${{LG_COMMON[@]}}" protocol-matrix \\
  --handshake-iterations 60 --arrivals 256 --rate-rps 800 \\
  --out-parquet "${{ARTIFACTS_DIR}}/parquet/network_samples_protocol_matrix.parquet" \\
  > "${{ARTIFACTS_DIR}}/raw/protocol_matrix.json"

# 3. Compression/SSRF & Suite C6 Bandit
"${{LOADGEN_BIN}}" "${{LG_COMMON[@]}}" compression-ssrf > "${{ARTIFACTS_DIR}}/raw/compression_ssrf.json"
"${{LOADGEN_BIN}}" "${{LG_COMMON[@]}}" suite-c6 > "${{ARTIFACTS_DIR}}/raw/suite_c6.json"

# 4. tc-netem WAN (1ms / 40ms / 180ms) SUT-filtered prio shaping + Suite C7 (MCP 1..512 sessions over 2-VM VPC)
for entry in "${{WAN_PROFILES[@]}}"; do
  IFS='|' read -r prof_name netem_args tbf_args <<< "${{entry}}"
  sudo tc qdisc del dev "${{NIC}}" root 2>/dev/null || true
  # Default traffic (IAP SSH / Cloud NAT) stays unshaped in band 1:1; ONLY SUT_INTERNAL_IP/32 enters band 1:3
  sudo tc qdisc add dev "${{NIC}}" root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
  sudo tc qdisc add dev "${{NIC}}" parent 1:3 handle 30: netem ${{netem_args}}
  sudo tc qdisc add dev "${{NIC}}" parent 30:1 handle 31: tbf ${{tbf_args}}
  sudo tc filter add dev "${{NIC}}" protocol ip parent 1:0 prio 1 u32 match ip dst "${{SUT_INTERNAL_IP}}/32" flowid 1:3
  tc -s qdisc show dev "${{NIC}}" > "${{ARTIFACTS_DIR}}/raw/qdisc_${{prof_name}}.txt"
  tc -s filter show dev "${{NIC}}" > "${{ARTIFACTS_DIR}}/raw/filter_${{prof_name}}.txt"

  for sess in "${{MCP_SESSIONS[@]}}"; do
    total_reqs=$((sess * 8))
    if [[ "${{total_reqs}}" -lt 64 ]]; then
      total_reqs=64
    fi
    echo "[${{WAVE_ID}}] wan=${{prof_name}} suite-c7 sessions=${{sess}} target=http://${{SUT_INTERNAL_IP}}:${{MCP_V6_HTTP_PORT}}/mcp" >> "${{ARTIFACTS_DIR}}/raw/loadgen_steps.log"
    "${{LOADGEN_BIN}}" "${{LG_COMMON[@]}}" suite-c7 \\
      --sessions "${{sess}}" \\
      --total-requests "${{total_reqs}}" \\
      --target-rps 1500 \\
      --cancel-probes 8 \\
      --target-url "http://${{SUT_INTERNAL_IP}}:${{MCP_V6_HTTP_PORT}}/mcp" \\
      --contender-label "vpc_sut_{sut_arch}_mcp_v6_${{prof_name}}_s${{sess}}" \\
      --out-parquet "${{ARTIFACTS_DIR}}/parquet/network_samples_c7_${{prof_name}}_s${{sess}}.parquet" \\
      > "${{ARTIFACTS_DIR}}/raw/suite_c7_${{prof_name}}_s${{sess}}.json"
  done
done
sudo tc qdisc del dev "${{NIC}}" root 2>/dev/null || true

# 5. Embedded Rust axum MCP Suite C7 reference sweep (1, 16, 64, 256, 512 sessions)
for sess in 1 16 64 256 512; do
  total_reqs=$((sess * 8))
  if [[ "${{total_reqs}}" -lt 64 ]]; then
    total_reqs=64
  fi
  "${{LOADGEN_BIN}}" "${{LG_COMMON[@]}}" suite-c7 \\
    --sessions "${{sess}}" \\
    --total-requests "${{total_reqs}}" \\
    --target-rps 2500 \\
    --cancel-probes 8 \\
    --contender-label "embedded_rust_axum_mcp_v6_s${{sess}}" \\
    --out-parquet "${{ARTIFACTS_DIR}}/parquet/network_samples_c7_embedded_s${{sess}}.parquet" \\
    > "${{ARTIFACTS_DIR}}/raw/suite_c7_embedded_s${{sess}}.json"
done

# 6. Suite C8 poison-pill watchdog isolation
"${{LOADGEN_BIN}}" "${{LG_COMMON[@]}}" suite-c8 \\
  --watchdog-ms 50 --workers 4 --poison-count 4 --benign-count 32 \\
  > "${{ARTIFACTS_DIR}}/raw/suite_c8.json"

# 7. Suite C9 zero-bypass legal acquisition gate
"${{LOADGEN_BIN}}" "${{LG_COMMON[@]}}" suite-c9 \\
  --out-parquet "${{ARTIFACTS_DIR}}/parquet/network_samples_c9.parquet" \\
  > "${{ARTIFACTS_DIR}}/raw/suite_c9.json"

# 8. Fail-closed Parquet magic + Suite C9 zero-bypass verification
python3 - "${{ARTIFACTS_DIR}}" <<'__PY_V6_NET_VERIFY__'
import json
import sys
from pathlib import Path

art = Path(sys.argv[1])
pq_files = sorted((art / "parquet").glob("*.parquet"))
if not pq_files:
    raise SystemExit("FATAL: Zero Parquet files emitted by v6 loadgen wave!")
for pq in pq_files:
    if pq.stat().st_size < 12:
        raise SystemExit(f"FATAL: Truncated Parquet output: {{pq}}")
    with pq.open("rb") as fh:
        head = fh.read(4)
        fh.seek(-4, 2)
        tail = fh.read(4)
    if head != b"PAR1" or tail != b"PAR1":
        raise SystemExit(f"FATAL: Corrupt Parquet magic in {{pq}}")

c9 = json.loads((art / "raw" / "suite_c9.json").read_text(encoding="utf-8"))
if not c9.get("all_passed", False):
    raise SystemExit("FATAL: Suite C9 did not pass all sub-suites!")
if int(c9.get("global_gated_host_packet_count", -1)) != 0:
    raise SystemExit(f"FATAL: Suite C9 gated_host_packet_count != 0: {{c9.get('global_gated_host_packet_count')}}")
if int(c9.get("global_ssrf_egress_count", -1)) != 0:
    raise SystemExit(f"FATAL: Suite C9 ssrf_egress_count != 0: {{c9.get('global_ssrf_egress_count')}}")

c8 = json.loads((art / "raw" / "suite_c8.json").read_text(encoding="utf-8"))
if not c8.get("passed", False):
    raise SystemExit("FATAL: Suite C8 watchdog isolation failed!")

(art / "raw" / "v6_loadgen_verification.json").write_text(
    json.dumps(
        {{
            "parquet_file_count": len(pq_files),
            "parquet_files": [p.name for p in pq_files],
            "suite_c9_all_passed": True,
            "suite_c9_gated_host_packet_count": 0,
            "suite_c9_ssrf_egress_count": 0,
            "suite_c8_passed": True,
        }},
        indent=2,
        sort_keys=True,
    )
    + "\\n",
    encoding="utf-8",
)
__PY_V6_NET_VERIFY__

emit_sha256_manifest
"""
    )


def render_w3v6_sut_script(run_id: str) -> str:
    """Render W3v6 2-VM x86_64 c4-standard-16-lssd SUT script."""
    return _render_v6_two_vm_sut_script(
        wave_id="W3v6",
        arch="x86_64",
        machine_type="c4-standard-16-lssd",
        plane_id="plane3_gcp_c4_x86_64",
        run_id=run_id,
    )


def render_w3v6_loadgen_script(run_id: str, *, c2_arrivals: int = V6_C2_MIN_ARRIVALS) -> str:
    """Render W3v6 2-VM x86_64 pure-Rust athena-loadgen script (runs on n4-standard-16 x86_64 loadgen VM)."""
    return _render_v6_two_vm_loadgen_script(
        wave_id="W3v6",
        sut_arch="x86_64",
        plane_id="plane3_gcp_n4_x86_64",
        sut_plane_id="plane3_gcp_c4_x86_64",
        run_id=run_id,
        c2_arrivals=c2_arrivals,
    )


def render_w4v6_sut_script(run_id: str) -> str:
    """Render W4v6 2-VM ARM64 c4a-standard-16-lssd SUT script."""
    return _render_v6_two_vm_sut_script(
        wave_id="W4v6",
        arch="arm64",
        machine_type="c4a-standard-16-lssd",
        plane_id="plane3_gcp_c4a_arm64",
        run_id=run_id,
    )


def render_w4v6_loadgen_script(run_id: str, *, c2_arrivals: int = V6_C2_MIN_ARRIVALS) -> str:
    """Render W4v6 2-VM ARM64 SUT pure-Rust athena-loadgen script (runs on n4-standard-16 x86_64 loadgen VM)."""
    return _render_v6_two_vm_loadgen_script(
        wave_id="W4v6",
        sut_arch="arm64",
        plane_id="plane3_gcp_n4_x86_64",
        sut_plane_id="plane3_gcp_c4a_arm64",
        run_id=run_id,
        c2_arrivals=c2_arrivals,
    )


def build_v6_gce_wave_plans(
    run_id: str,
    *,
    zone: str = DEFAULT_ZONE,
    c4a_zone: str = DEFAULT_C4A_ZONE,
    soak_timeout_s: int = 5400,
    sample_docs: int = V6_CORPUS_MIN_DOCS,
    c2_arrivals: int = V6_C2_MIN_ARRIVALS,
) -> dict[str, WavePlan]:
    """Build all 5 quota-compliant sequential v6 GCE VM wave plans (W1v6, W2v6, W2b_v6, W3v6, W4v6)."""
    slug = _slug_run_id(run_id)

    w1v6 = WavePlan(
        wave_id="W1v6",
        title="v6 x86_64 C4-16-LSSD Rust Harness/Oracles PMU + PGO+BOLT + Allocator FAF + cgroups-v2 PSI (n=1,000)",
        description=(
            "c4-standard-16-lssd (x86_64, SMT-off, ALL_CORE_MAX turbo with fallback, standard PMU): "
            "athena-harness + athena-oracles on n=1,000 stratified real cc_warc_10k + wikimedia_full "
            "Parquet shards, perf stat PMU, PGO+BOLT (rust_1_99_1 vs rust_1_100_0), 4-allocator FAF_end "
            "(system/glibc, alloc-jemalloc, alloc-mimalloc, alloc-snmalloc), direct kernel cgroups v2 PSI "
            "(128/256/512 MiB, swap=0, CPUQuota=50%), src_immutability_receipt.json, SHA256SUMS.txt."
        ),
        vms=(
            VmSpec(
                name=f"athena-w1v6-c4-{slug}",
                role="sut",
                machine_type="c4-standard-16-lssd",
                zone=zone,
                boot_disk_gb=120,
                image_family="debian-13",
                performance_monitoring_unit="standard",
                threads_per_core=1,
                turbo_mode="ALL_CORE_MAX",
                max_run_duration="4h",
                instance_termination_action="DELETE",
                tags=(IAP_SSH_TAG, SUT_TAG),
                labels=(*V6_BASE_LABELS, ("wave", "w1v6"), ("role", "sut")),
            ),
        ),
        workloads=(
            "v6_athena_harness_oracles_n1000_cc_warc_10k_wikimedia_full",
            "v6_perf_stat_hardware_pmu_x86_64",
            "v6_pgo_bolt_rust_1_99_1_vs_rust_1_100_0",
            "v6_allocator_faf_end_system_jemalloc_mimalloc_snmalloc",
            "v6_direct_cgroup_v2_psi_128_256_512m_cpuquota_50pct",
        ),
        estimated_hours=2.5,
        remote_scripts={
            "sut": render_w1v6_x86_c4_script(
                run_id, soak_timeout_s=soak_timeout_s, sample_docs=sample_docs
            )
        },
        expected_parquet_tables=(),
        requires_two_vm_vpc=False,
        soak_timeout_s=soak_timeout_s,
    )

    w2v6 = WavePlan(
        wave_id="W2v6",
        title="v6 ARM64 C4A-16-LSSD Axion Rust Harness/Oracles PMU + PGO+BOLT + Allocator FAF + cgroups-v2 PSI (n=1,000)",
        description=(
            "c4a-standard-16-lssd (ARM64 Axion Neoverse-V2 +lse, debian-13-arm64, standard PMU, "
            "omitting --threads-per-core and --turbo-mode): ARM64 mirror of W1v6 on n=1,000 stratified "
            "real cc_warc_10k + wikimedia_full Parquet shards."
        ),
        vms=(
            VmSpec(
                name=f"athena-w2v6-c4a-{slug}",
                role="sut",
                machine_type="c4a-standard-16-lssd",
                zone=c4a_zone,
                boot_disk_gb=120,
                image_family="debian-13-arm64",
                performance_monitoring_unit="standard",
                threads_per_core=None,
                turbo_mode=None,
                max_run_duration="4h",
                instance_termination_action="DELETE",
                tags=(IAP_SSH_TAG, SUT_TAG),
                labels=(*V6_BASE_LABELS, ("wave", "w2v6"), ("role", "sut")),
            ),
        ),
        workloads=(
            "v6_athena_harness_oracles_n1000_cc_warc_10k_wikimedia_full_arm64",
            "v6_perf_stat_hardware_pmu_neoverse_v2_arm64",
            "v6_pgo_bolt_rust_1_99_1_vs_rust_1_100_0_arm64",
            "v6_allocator_faf_end_system_jemalloc_mimalloc_snmalloc_arm64",
            "v6_direct_cgroup_v2_psi_128_256_512m_cpuquota_50pct_arm64",
        ),
        estimated_hours=2.5,
        remote_scripts={
            "sut": render_w2v6_arm64_c4a_script(
                run_id, soak_timeout_s=soak_timeout_s, sample_docs=sample_docs
            )
        },
        expected_parquet_tables=(),
        requires_two_vm_vpc=False,
        soak_timeout_s=soak_timeout_s,
    )

    w2b_v6 = WavePlan(
        wave_id="W2b_v6",
        title="v6 x86_64 N4-16 Rust Harness/Oracles PGO+BOLT + Allocator FAF + cgroups-v2 PSI (n=1,000)",
        description=(
            "n4-standard-16 (x86_64 cost-efficiency baseline, hyperdisk-balanced only without LSSD): "
            "athena-harness + athena-oracles on n=1,000 stratified real cc_warc_10k + wikimedia_full "
            "Parquet shards, PGO+BOLT (rust_1_99_1 vs rust_1_100_0), 4-allocator FAF_end, direct kernel "
            "cgroups v2 PSI (128/256/512 MiB + CPUQuota=50%)."
        ),
        vms=(
            VmSpec(
                name=f"athena-w2bv6-n4-{slug}",
                role="sut",
                machine_type="n4-standard-16",
                zone=zone,
                boot_disk_gb=120,
                image_family="debian-13",
                performance_monitoring_unit=None,
                threads_per_core=None,
                turbo_mode=None,
                max_run_duration="4h",
                instance_termination_action="DELETE",
                tags=(IAP_SSH_TAG, SUT_TAG),
                labels=(*V6_BASE_LABELS, ("wave", "w2b-v6"), ("role", "sut")),
            ),
        ),
        workloads=(
            "v6_athena_harness_oracles_n1000_cc_warc_10k_wikimedia_full_n4",
            "v6_pgo_bolt_rust_1_99_1_vs_rust_1_100_0_n4",
            "v6_allocator_faf_end_system_jemalloc_mimalloc_snmalloc_n4",
            "v6_direct_cgroup_v2_psi_128_256_512m_cpuquota_50pct_n4",
        ),
        estimated_hours=2.5,
        remote_scripts={
            "sut": render_w2b_v6_x86_n4_script(
                run_id, soak_timeout_s=soak_timeout_s, sample_docs=sample_docs
            )
        },
        expected_parquet_tables=(),
        requires_two_vm_vpc=False,
        soak_timeout_s=soak_timeout_s,
    )

    w3v6 = WavePlan(
        wave_id="W3v6",
        title="v6 2-VM VPC Pure-Rust athena-loadgen Network/WAN/MCP/C9 (x86_64 C4-16-LSSD SUT)",
        description=(
            "n4-standard-16 Load-Gen <-> c4-standard-16-lssd SUT (32/32 vCPU, 200/500 GB HDB): "
            "pure-Rust athena-loadgen open-loop Poisson+Hawkes 200k C2 (paired SingleFlight survival), "
            "protocol-matrix (H1/H2/QUIC-H3, aws-lc-rs vs ring, 304, Accept: text/markdown), "
            "tc-netem WAN (1/40/180ms), suite-c7 (MCP 1..512 sessions), suite-c8, suite-c9 zero-bypass."
        ),
        vms=(
            VmSpec(
                name=f"athena-w3v6-lg-{slug}",
                role="loadgen",
                machine_type="n4-standard-16",
                zone=zone,
                boot_disk_gb=80,
                image_family="debian-13",
                performance_monitoring_unit=None,
                threads_per_core=None,
                turbo_mode=None,
                max_run_duration="3h",
                instance_termination_action="DELETE",
                tags=(IAP_SSH_TAG, LOADGEN_TAG),
                labels=(*V6_BASE_LABELS, ("wave", "w3v6"), ("role", "loadgen")),
            ),
            VmSpec(
                name=f"athena-w3v6-c4-{slug}",
                role="sut",
                machine_type="c4-standard-16-lssd",
                zone=zone,
                boot_disk_gb=120,
                image_family="debian-13",
                performance_monitoring_unit="standard",
                threads_per_core=1,
                turbo_mode="ALL_CORE_MAX",
                max_run_duration="3h",
                instance_termination_action="DELETE",
                tags=(IAP_SSH_TAG, SUT_TAG),
                labels=(*V6_BASE_LABELS, ("wave", "w3v6"), ("role", "sut")),
            ),
        ),
        workloads=(
            "v6_athena_loadgen_c2_200k_poisson_hawkes_singleflight_x86_64",
            "v6_protocol_matrix_h1_h2_h3_aws_lc_rs_vs_ring_304_markdown_x86_64",
            "v6_tc_netem_wan_1_40_180ms_sut_filtered_x86_64",
            "v6_suite_c7_mcp_1_512_sessions_x86_64",
            "v6_suite_c8_watchdog_and_c9_zero_bypass_x86_64",
        ),
        estimated_hours=2.0,
        remote_scripts={
            "sut": render_w3v6_sut_script(run_id),
            "loadgen": render_w3v6_loadgen_script(run_id, c2_arrivals=c2_arrivals),
        },
        expected_parquet_tables=(),
        requires_two_vm_vpc=True,
    )

    w4v6 = WavePlan(
        wave_id="W4v6",
        title="v6 2-VM VPC Pure-Rust athena-loadgen Network/WAN/MCP/C9 (ARM64 C4A-16-LSSD SUT)",
        description=(
            "n4-standard-16 Load-Gen <-> c4a-standard-16-lssd ARM64 Axion SUT (32/32 vCPU, 200/500 GB HDB): "
            "pure-Rust athena-loadgen open-loop Poisson+Hawkes 200k C2, protocol-matrix (H1/H2/QUIC-H3, "
            "aws-lc-rs vs ring, 304, Accept: text/markdown), tc-netem WAN (1/40/180ms), suite-c7 (1..512), "
            "suite-c8, suite-c9 zero-bypass."
        ),
        vms=(
            VmSpec(
                name=f"athena-w4v6-lg-{slug}",
                role="loadgen",
                machine_type="n4-standard-16",
                zone=zone,
                boot_disk_gb=80,
                image_family="debian-13",
                performance_monitoring_unit=None,
                threads_per_core=None,
                turbo_mode=None,
                max_run_duration="3h",
                instance_termination_action="DELETE",
                tags=(IAP_SSH_TAG, LOADGEN_TAG),
                labels=(*V6_BASE_LABELS, ("wave", "w4v6"), ("role", "loadgen")),
            ),
            VmSpec(
                name=f"athena-w4v6-c4a-{slug}",
                role="sut",
                machine_type="c4a-standard-16-lssd",
                zone=c4a_zone,
                boot_disk_gb=120,
                image_family="debian-13-arm64",
                performance_monitoring_unit="standard",
                threads_per_core=None,
                turbo_mode=None,
                max_run_duration="3h",
                instance_termination_action="DELETE",
                tags=(IAP_SSH_TAG, SUT_TAG),
                labels=(*V6_BASE_LABELS, ("wave", "w4v6"), ("role", "sut")),
            ),
        ),
        workloads=(
            "v6_athena_loadgen_c2_200k_poisson_hawkes_singleflight_arm64",
            "v6_protocol_matrix_h1_h2_h3_aws_lc_rs_vs_ring_304_markdown_arm64",
            "v6_tc_netem_wan_1_40_180ms_sut_filtered_arm64",
            "v6_suite_c7_mcp_1_512_sessions_arm64",
            "v6_suite_c8_watchdog_and_c9_zero_bypass_arm64",
        ),
        estimated_hours=2.0,
        remote_scripts={
            "sut": render_w4v6_sut_script(run_id),
            "loadgen": render_w4v6_loadgen_script(run_id, c2_arrivals=c2_arrivals),
        },
        expected_parquet_tables=(),
        requires_two_vm_vpc=True,
    )

    plans = {
        "W1v6": w1v6,
        "W2v6": w2v6,
        "W2b_v6": w2b_v6,
        "W3v6": w3v6,
        "W4v6": w4v6,
    }
    for plan in plans.values():
        validate_wave_quotas(plan)
    return plans


def build_v6_wave_plans(
    run_id: str,
    *,
    zone: str = DEFAULT_ZONE,
    c4a_zone: str = DEFAULT_C4A_ZONE,
    region: str = AUTHORIZED_REGION,
    project_id: str = AUTHORIZED_PROJECT_ID,
    soak_timeout_s: int = 5400,
    sample_docs: int = V6_CORPUS_MIN_DOCS,
    c2_arrivals: int = V6_C2_MIN_ARRIVALS,
) -> dict[str, WavePlan | CloudRunWavePlan]:
    """Build all 6 Athena-CloudBench v6 wave plans: GCE W1v6–W4v6 (+W2b_v6) and Cloud Run W5v6."""
    plans: dict[str, WavePlan | CloudRunWavePlan] = dict(
        build_v6_gce_wave_plans(
            run_id,
            zone=zone,
            c4a_zone=c4a_zone,
            soak_timeout_s=soak_timeout_s,
            sample_docs=sample_docs,
            c2_arrivals=c2_arrivals,
        )
    )
    plans["W5v6"] = build_w5v6_cloudrun_plan(run_id, region=region, project_id=project_id)
    return plans


def _resolve_requested_wave_plans(
    run_id: str,
    wave_ids: Sequence[str],
    *,
    zone: str,
    c4a_zone: str,
    include_cloudrun: bool = False,
) -> tuple[list[str], dict[str, WavePlan | CloudRunWavePlan]]:
    """Resolve v5 and/or v6 wave IDs (preserving exact v5 defaults while supporting W1v6–W5v6)."""
    v5_plans: dict[str, WavePlan | CloudRunWavePlan] = dict(
        build_default_wave_plans(run_id, zone=zone, c4a_zone=c4a_zone)
    )
    v6_plans: dict[str, WavePlan | CloudRunWavePlan] = (
        build_v6_wave_plans(run_id, zone=zone, c4a_zone=c4a_zone)
        if include_cloudrun
        else dict(build_v6_gce_wave_plans(run_id, zone=zone, c4a_zone=c4a_zone))
    )
    combined: dict[str, WavePlan | CloudRunWavePlan] = {**v5_plans, **v6_plans}
    upper_to_canonical = {k.upper(): k for k in combined}

    canonical_ids: list[str] = []
    unknown: list[str] = []
    for raw_id in wave_ids:
        key = upper_to_canonical.get(raw_id.strip().upper())
        if key is None:
            unknown.append(raw_id)
        else:
            canonical_ids.append(key)
    if unknown:
        raise SpecValidationError(f"Unknown wave IDs: {unknown}; valid={sorted(combined)}")
    return canonical_ids, combined


# ---------------------------------------------------------------------------
# Strict Bidirectional SHA-256 Artifact Manifest Verification
# ---------------------------------------------------------------------------


def verify_sha256_manifest(artifact_dir: Path, manifest_name: str = "SHA256SUMS.txt") -> dict[str, str]:
    """Bidirectionally verify SHA256SUMS.txt against actual bytes & files on disk."""
    raw_dir = Path(artifact_dir)
    if raw_dir.is_symlink() or not raw_dir.is_dir():
        raise ManifestVerificationError(f"Artifact directory missing or symlink: {artifact_dir}")
    root = raw_dir.resolve()
    manifest_path = root / manifest_name
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ManifestVerificationError(f"Missing or non-file SHA-256 manifest: {manifest_path}")

    verified: dict[str, str] = {}
    lines = manifest_path.read_text(encoding="utf-8").splitlines()
    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line:
            continue
        if "\x00" in line:
            raise ManifestVerificationError(f"NUL byte refused in SHA256SUMS line {line_no}")
        match = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
        if not match:
            raise ManifestVerificationError(
                f"Malformed SHA256SUMS line {line_no}: {raw_line!r}"
            )
        expected_hex = match.group(1).lower()
        rel_str = match.group(2).strip()
        if not _SHA256_HEX_RE.match(expected_hex):
            raise ManifestVerificationError(f"Invalid SHA-256 digest on line {line_no}")
        if not rel_str or "\\" in rel_str:
            raise ManifestVerificationError(
                f"Unsafe path in SHA256SUMS line {line_no}: {rel_str!r}"
            )

        rel_posix = PurePosixPath(rel_str)
        if (
            rel_posix.is_absolute()
            or not rel_posix.parts
            or ".." in rel_posix.parts
            or "." in rel_posix.parts
        ):
            raise ManifestVerificationError(
                f"Unsafe path in SHA256SUMS line {line_no}: {rel_str!r}"
            )
        normalized_rel = rel_posix.as_posix()
        if normalized_rel == manifest_name:
            raise ManifestVerificationError(
                f"Manifest file {manifest_name!r} must not list itself."
            )
        if normalized_rel in verified:
            raise ManifestVerificationError(
                f"Duplicate entry in SHA256SUMS: {normalized_rel!r}"
            )

        cur = root
        for part in rel_posix.parts:
            cur = cur / part
            if cur.is_symlink():
                raise ManifestVerificationError(
                    f"Symlink refused in artifact bundle: {normalized_rel!r}"
                )

        resolved = cur.resolve()
        try:
            resolved.relative_to(root)
        except ValueError as exc:
            raise ManifestVerificationError(
                f"Artifact path escapes bundle root: {normalized_rel!r}"
            ) from exc
        if not resolved.is_file():
            raise ManifestVerificationError(f"Listed artifact missing on disk: {normalized_rel!r}")

        hasher = hashlib.sha256()
        with resolved.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                hasher.update(chunk)
        actual_hex = hasher.hexdigest()
        if actual_hex != expected_hex:
            raise ManifestVerificationError(
                f"SHA-256 mismatch for {normalized_rel!r}: expected {expected_hex}, got {actual_hex}"
            )
        verified[normalized_rel] = actual_hex

    if not verified:
        raise ManifestVerificationError(f"SHA-256 manifest {manifest_path} contains zero entries.")

    # Reverse pass: detect ANY unlisted file or symlink on disk
    disk_files: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        cur_dir = Path(dirpath)
        for dname in dirnames:
            dpath = cur_dir / dname
            if dpath.is_symlink():
                raise ManifestVerificationError(
                    f"Unlisted directory symlink refused in artifact bundle: {dpath.relative_to(root).as_posix()!r}"
                )
        for fname in filenames:
            fpath = cur_dir / fname
            rel_on_disk = fpath.relative_to(root).as_posix()
            if fpath.is_symlink():
                raise ManifestVerificationError(
                    f"Unlisted file symlink refused in artifact bundle: {rel_on_disk!r}"
                )
            if rel_on_disk == manifest_name:
                continue
            if not fpath.is_file():
                raise ManifestVerificationError(
                    f"Non-regular file refused in artifact bundle: {rel_on_disk!r}"
                )
            disk_files.add(rel_on_disk)

    extra_on_disk = sorted(disk_files - set(verified.keys()))
    if extra_on_disk:
        raise ManifestVerificationError(
            f"Bidirectional SHA-256 manifest mismatch: unlisted file(s) present on disk: {extra_on_disk}"
        )

    return verified

# ---------------------------------------------------------------------------
# Plane-3 Orchestrator Engine
# ---------------------------------------------------------------------------


def _clean_directory_safely(target_dir: Path) -> None:
    """Remove any pre-existing stale directory (refusing symlinks) and recreate empty."""
    if target_dir.is_symlink():
        raise ManifestVerificationError(f"Refusing to operate on symlink directory: {target_dir}")
    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)


class Plane3Orchestrator:
    """Sequential GCE orchestrator with strict quotas, attribution, and zero-orphan cleanup."""

    def __init__(
        self,
        *,
        project_id: str = AUTHORIZED_PROJECT_ID,
        region: str = AUTHORIZED_REGION,
        zone: str = DEFAULT_ZONE,
        c4a_zone: str = DEFAULT_C4A_ZONE,
        quotas: QuotaLimits = VERIFIED_QUOTAS,
        runner: CommandRunner = default_command_runner,
        clock: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
        dry_run: bool = False,
        budget_cap_usd: float | None = None,
    ) -> None:
        _validate_project_id(project_id)
        self.project_id = project_id
        self.region = region
        self.zone = zone
        self.c4a_zone = c4a_zone
        self.quotas = quotas
        self.runner = runner
        self.clock = clock
        self.sleep_fn = sleep_fn
        self.dry_run = dry_run
        self.budget_cap_usd = _validate_budget_cap(budget_cap_usd)

    def _exec(
        self,
        cmd: Sequence[str],
        *,
        timeout_s: float | None = 600.0,
        allow_fail: bool = False,
        recorded: list[list[str]] | None = None,
    ) -> CommandResult:
        cmd_list = list(cmd)
        if recorded is not None:
            recorded.append(cmd_list)
        if self.dry_run:
            return CommandResult(returncode=0, stdout="[]", stderr="")
        env = build_gcloud_env() if cmd_list and cmd_list[0] == "gcloud" else dict(os.environ)
        res = self.runner(cmd_list, env, timeout_s)
        if res.returncode != 0 and not allow_fail:
            raise CommandExecutionError(cmd_list, res.returncode, res.stdout, res.stderr)
        return res

    def list_active_instances(
        self,
        *,
        name_prefix: str | None = None,
        recorded: list[list[str]] | None = None,
    ) -> list[dict[str, Any]]:
        """List Compute Engine instances with mandatory data reduction flags."""
        cmd = [
            "gcloud",
            "compute",
            "instances",
            "list",
            f"--project={self.project_id}",
            "--format=json(name,zone,status,machineType)",
            "--limit=100",
            "--quiet",
        ]
        if name_prefix:
            cmd.append(f"--filter=name:{name_prefix}*")
        res = self._exec(cmd, timeout_s=120.0, recorded=recorded)
        if not res.stdout.strip():
            return []
        try:
            parsed = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            raise OrchestratorError(f"Malformed instances list JSON: {exc}") from exc
        if not isinstance(parsed, list):
            raise OrchestratorError(f"Unexpected instances list payload: {type(parsed).__name__}")
        return parsed

    def verify_zero_orphan_vms(self, recorded: list[list[str]] | None = None) -> list[dict[str, Any]]:
        """Return currently running/provisioned instances (expected empty list `[]`)."""
        return self.list_active_instances(recorded=recorded)

    def ensure_wave0_ready(self) -> dict[str, Any]:
        """Idempotently verify/provision Wave-0 router, NAT, tag firewalls, GCS, and BigQuery."""
        recorded: list[list[str]] = []
        cmds = build_wave0_commands(project_id=self.project_id, region=self.region)
        actions: dict[str, str] = {}

        routers_res = self._exec(
            [
                "gcloud",
                "compute",
                "routers",
                "list",
                f"--project={self.project_id}",
                f"--regions={self.region}",
                "--format=json(name,network,nats)",
                "--limit=50",
                "--quiet",
            ],
            recorded=recorded,
        )
        try:
            routers = json.loads(routers_res.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise OrchestratorError(f"Malformed routers list JSON: {exc}") from exc
        if not isinstance(routers, list):
            raise OrchestratorError(f"Unexpected routers payload: {type(routers).__name__}")

        router_obj = next((r for r in routers if isinstance(r, dict) and r.get("name") == ROUTER_NAME), None)
        if router_obj is None:
            self._exec(cmds["create_router"], recorded=recorded)
            actions["router"] = "created" if not self.dry_run else "planned"
            existing_nats: list[dict[str, Any]] = []
        else:
            r_net = router_obj.get("network")
            if (
                not r_net
                or (
                    not str(r_net).rstrip("/").endswith(f"/networks/{VPC_NETWORK}")
                    and str(r_net) != VPC_NETWORK
                )
            ):
                raise SpecValidationError(
                    f"Existing router {ROUTER_NAME!r} attached to missing or wrong network {r_net!r}; expected {VPC_NETWORK!r}."
                )
            actions["router"] = "exists"
            existing_nats = list(router_obj.get("nats") or [])

        if any(isinstance(n, dict) and n.get("name") == NAT_NAME for n in existing_nats):
            actions["nat"] = "exists"
        else:
            self._exec(cmds["create_nat"], recorded=recorded)
            actions["nat"] = "created" if not self.dry_run else "planned"

        fw_res = self._exec(
            [
                "gcloud",
                "compute",
                "firewall-rules",
                "list",
                f"--project={self.project_id}",
                f'--filter=network~"/networks/{VPC_NETWORK}$"',
                "--format=json(name,network,sourceTags,targetTags,sourceRanges,sourceServiceAccounts,targetServiceAccounts)",
                "--limit=50",
                "--quiet",
            ],
            recorded=recorded,
        )
        try:
            fw_list = json.loads(fw_res.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise OrchestratorError(f"Malformed firewall-rules list JSON: {exc}") from exc
        if not isinstance(fw_list, list):
            raise OrchestratorError(f"Unexpected firewall-rules payload: {type(fw_list).__name__}")
        fw_by_name = {f.get("name"): f for f in fw_list if isinstance(f, dict) and f.get("name")}

        for fw_key, fw_name, exp_src_tag, exp_tgt_tag in (
            ("create_fw_loadgen_to_sut", FIREWALL_LOADGEN_TO_SUT, LOADGEN_TAG, SUT_TAG),
            ("create_fw_sut_to_loadgen", FIREWALL_SUT_TO_LOADGEN, SUT_TAG, LOADGEN_TAG),
        ):
            if fw_name in fw_by_name:
                fw_obj = fw_by_name[fw_name]
                if fw_obj.get("sourceRanges"):
                    raise SpecValidationError(
                        f"Existing east-west firewall {fw_name!r} MUST be tag-only, found sourceRanges={fw_obj['sourceRanges']!r}."
                    )
                if fw_obj.get("sourceServiceAccounts") or fw_obj.get("targetServiceAccounts"):
                    raise SpecValidationError(
                        f"Existing east-west firewall {fw_name!r} MUST be tag-only (no service accounts)."
                    )
                if set(fw_obj.get("sourceTags") or []) != {exp_src_tag}:
                    raise SpecValidationError(
                        f"Existing firewall {fw_name!r} has missing or wrong sourceTags={fw_obj.get('sourceTags')!r}; expected [{exp_src_tag!r}]."
                    )
                if set(fw_obj.get("targetTags") or []) != {exp_tgt_tag}:
                    raise SpecValidationError(
                        f"Existing firewall {fw_name!r} has missing or wrong targetTags={fw_obj.get('targetTags')!r}; expected [{exp_tgt_tag!r}]."
                    )
                actions[fw_name] = "exists"
            else:
                self._exec(cmds[fw_key], recorded=recorded)
                actions[fw_name] = "created" if not self.dry_run else "planned"

        bkt_list_cmd = [
            "gcloud",
            "storage",
            "buckets",
            "list",
            GCS_ARCHIVE_BUCKET,
            f"--project={self.project_id}",
            "--format=json(name,storage_url,location,uniform_bucket_level_access)",
            "--limit=5",
            "--quiet",
        ]
        bkt_res = self._exec(bkt_list_cmd, allow_fail=True, recorded=recorded)
        if bkt_res.returncode != 0:
            if not _is_not_found_result(bkt_res):
                raise CommandExecutionError(bkt_list_cmd, bkt_res.returncode, bkt_res.stdout, bkt_res.stderr)
            buckets: list[dict[str, Any]] = []
        else:
            try:
                buckets = json.loads(bkt_res.stdout or "[]")
            except json.JSONDecodeError as exc:
                raise OrchestratorError(f"Malformed GCS buckets list JSON: {exc}") from exc
            if not isinstance(buckets, list):
                raise OrchestratorError(f"Unexpected GCS buckets payload: {type(buckets).__name__}")

        expected_bkt_name = GCS_ARCHIVE_BUCKET.removeprefix("gs://")
        bkt_obj = next(
            (
                b
                for b in buckets
                if isinstance(b, dict)
                and (
                    b.get("name") == expected_bkt_name
                    or str(b.get("storage_url", "")).rstrip("/") == GCS_ARCHIVE_BUCKET
                )
            ),
            None,
        )
        if bkt_obj is not None:
            bkt_loc = bkt_obj.get("location")
            if not bkt_loc or str(bkt_loc).lower() != self.region.lower():
                raise SpecValidationError(
                    f"Existing GCS bucket {GCS_ARCHIVE_BUCKET} has missing or wrong location {bkt_loc!r}, expected {self.region!r} (zero-egress requirement)."
                )
            ubla = bkt_obj.get("uniform_bucket_level_access")
            if ubla is not True:
                raise SpecValidationError(
                    f"Existing GCS bucket {GCS_ARCHIVE_BUCKET} must have uniform_bucket_level_access=True, got {ubla!r}."
                )
            actions["gcs_bucket"] = "exists"
        else:
            self._exec(cmds["create_gcs_bucket"], recorded=recorded)
            actions["gcs_bucket"] = "created" if not self.dry_run else "planned"

        bq_show_cmd = build_bq_command(
            "show",
            [f"{self.project_id}:{BQ_DATASET}"],
            project_id=self.project_id,
            global_flags=("--format=prettyjson",),
        )
        bq_res = self._exec(bq_show_cmd, allow_fail=True, recorded=recorded)
        if self.dry_run:
            self._exec(cmds["create_bq_dataset"], recorded=recorded)
            actions["bq_dataset"] = "planned"
        elif bq_res.returncode == 0:
            try:
                bq_meta = json.loads(bq_res.stdout or "{}")
            except json.JSONDecodeError as exc:
                raise OrchestratorError(f"Malformed bq show JSON: {exc}") from exc
            if not isinstance(bq_meta, dict):
                raise OrchestratorError(f"Unexpected bq show payload: {type(bq_meta).__name__}")
            ds_loc = bq_meta.get("location")
            if not ds_loc or str(ds_loc).lower() != BQ_LOCATION.lower():
                raise SpecValidationError(
                    f"Existing BigQuery dataset {BQ_DATASET} has missing or wrong location {ds_loc!r}, expected {BQ_LOCATION!r}."
                )
            actions["bq_dataset"] = "exists"
        else:
            if not _is_not_found_result(bq_res):
                raise CommandExecutionError(bq_show_cmd, bq_res.returncode, bq_res.stdout, bq_res.stderr)
            self._exec(cmds["create_bq_dataset"], recorded=recorded)
            actions["bq_dataset"] = "created"

        return {"actions": actions, "commands": recorded}

    def provision_vm(
        self,
        spec: VmSpec,
        *,
        recorded: list[list[str]] | None = None,
    ) -> tuple[bool, CommandResult]:
        """Provision a VM with automatic single fallback omitting --turbo-mode on C4 API rejection."""
        cmd = build_vm_create_command(spec, project_id=self.project_id, omit_turbo_mode=False)
        res = self._exec(cmd, allow_fail=True, timeout_s=600.0, recorded=recorded)
        if res.returncode == 0:
            return False, res

        if spec.family == "c4" and spec.turbo_mode is not None and is_turbo_mode_rejection(res.stderr):
            fallback_cmd = build_vm_create_command(
                spec, project_id=self.project_id, omit_turbo_mode=True
            )
            fallback_res = self._exec(fallback_cmd, allow_fail=False, timeout_s=600.0, recorded=recorded)
            return True, fallback_res

        raise CommandExecutionError(cmd, res.returncode, res.stdout, res.stderr)

    def wait_for_iap_ssh(
        self,
        vm: VmSpec,
        *,
        max_attempts: int = 12,
        backoff_s: float = 5.0,
        known_hosts_file: Path | str | None = None,
        recorded: list[list[str]] | None = None,
    ) -> None:
        """Poll IAP-tunneled SSH readiness on a freshly provisioned VM."""
        cmd = build_iap_ssh_command(
            vm.name,
            "true",
            zone=vm.zone,
            project_id=self.project_id,
            known_hosts_file=known_hosts_file,
        )
        last_err = ""
        for attempt in range(1, max_attempts + 1):
            res = self._exec(cmd, timeout_s=60.0, allow_fail=True, recorded=recorded)
            if res.returncode == 0:
                return
            last_err = res.stderr.strip()
            if attempt < max_attempts:
                self.sleep_fn(backoff_s)
        raise OrchestratorError(
            f"IAP SSH on {vm.name} did not become ready after {max_attempts} attempts: {last_err}"
        )

    def get_internal_ip(
        self,
        vm: VmSpec,
        *,
        recorded: list[list[str]] | None = None,
    ) -> str:
        """Resolve internal VPC IPv4 address of a running VM."""
        cmd = [
            "gcloud",
            "compute",
            "instances",
            "describe",
            vm.name,
            f"--project={self.project_id}",
            f"--zone={vm.zone}",
            "--format=value(networkInterfaces[0].networkIP)",
            "--quiet",
        ]
        res = self._exec(cmd, timeout_s=60.0, recorded=recorded)
        ip_str = res.stdout.strip()
        if self.dry_run:
            return "10.72.0.10"
        if not ip_str:
            raise OrchestratorError(f"Could not determine internal IP for VM {vm.name}")
        return ip_str

    def stage_repo_bundle(
        self,
        vm: VmSpec,
        repo_bundle_tarball: Path,
        *,
        known_hosts_file: Path | str | None = None,
        recorded: list[list[str]] | None = None,
    ) -> None:
        """Upload, SHA-256 verify on VM, and extract a local repo tarball via IAP-SCP (`--no-same-owner`)."""
        if not self.dry_run and not repo_bundle_tarball.is_file():
            raise SpecValidationError(f"Repo bundle tarball not found: {repo_bundle_tarball}")
        bundle_sha256 = (
            hashlib.sha256(repo_bundle_tarball.read_bytes()).hexdigest()
            if (not self.dry_run and repo_bundle_tarball.is_file())
            else ("0" * 64)
        )
        scp_cmd = build_iap_scp_command(
            str(repo_bundle_tarball),
            f"{vm.name}:/tmp/athena_repo.tar.gz",
            zone=vm.zone,
            project_id=self.project_id,
            recurse=False,
            compress=False,
            known_hosts_file=known_hosts_file,
        )
        self._exec(scp_cmd, timeout_s=300.0, recorded=recorded)
        verify_line = shlex.quote(f"{bundle_sha256}  /tmp/athena_repo.tar.gz")
        unpack_cmd = build_iap_ssh_command(
            vm.name,
            f"echo {verify_line} | sha256sum -c - && "
            "rm -rf /var/tmp/athena_repo && mkdir -p /var/tmp/athena_repo && "
            "tar --no-same-owner -xzf /tmp/athena_repo.tar.gz -C /var/tmp/athena_repo && "
            "rm -f /tmp/athena_repo.tar.gz",
            zone=vm.zone,
            project_id=self.project_id,
            known_hosts_file=known_hosts_file,
        )
        self._exec(unpack_cmd, timeout_s=180.0, recorded=recorded)

    def _delete_vms_resilient(
        self,
        vms: Sequence[VmSpec],
        recorded: list[list[str]] | None = None,
    ) -> list[str]:
        deleted: list[str] = []
        by_zone: dict[str, list[str]] = {}
        for vm in vms:
            by_zone.setdefault(vm.zone, []).append(vm.name)
        for z, names in by_zone.items():
            del_cmd = build_vm_delete_command(names, zone=z, project_id=self.project_id)
            del_res = self._exec(del_cmd, timeout_s=600.0, allow_fail=True, recorded=recorded)
            if del_res.returncode == 0:
                deleted.extend(names)
            else:
                force_cmd = [*del_cmd[:-1], "--no-graceful-shutdown", "--quiet"]
                force_res = self._exec(force_cmd, timeout_s=600.0, allow_fail=True, recorded=recorded)
                if force_res.returncode == 0:
                    deleted.extend(names)
        return deleted

    def _push_script(
        self,
        vm: VmSpec,
        wave: WavePlan,
        scripts_dir: Path,
        recorded: list[list[str]],
        *,
        known_hosts_file: Path | str | None = None,
    ) -> Path:
        script_text = wave.remote_scripts[vm.role]
        local_script = scripts_dir / f"{wave.wave_id}_{vm.role}.sh"
        local_script.write_text(script_text, encoding="utf-8", newline="\n")
        scp_push = build_iap_scp_command(
            str(local_script),
            f"{vm.name}:/tmp/{local_script.name}",
            zone=vm.zone,
            project_id=self.project_id,
            recurse=False,
            compress=False,
            known_hosts_file=known_hosts_file,
        )
        self._exec(scp_push, timeout_s=180.0, recorded=recorded)
        return local_script

    def run_wave(
        self,
        wave: WavePlan,
        *,
        run_id: str,
        local_work_root: Path,
        upload_to_gcs: bool = True,
        load_to_bq: bool = True,
        repo_bundle_tarball: Path | None = None,
    ) -> WaveReceipt:
        """Execute one Plane-3 wave end-to-end with guaranteed zero-orphan VM teardown."""
        _slug_run_id(run_id)
        validate_wave_quotas(wave, self.quotas)

        started_utc = dt.datetime.now(dt.timezone.utc).isoformat()
        t0 = self.clock()
        recorded: list[list[str]] = []
        attempted_vms: list[VmSpec] = []
        created_vms: list[VmSpec] = []
        deleted_names: list[str] = []
        orphan_names: list[str] = []
        turbo_fallbacks: dict[str, bool] = {}
        verified_artifacts: dict[str, str] = {}
        gcs_uri: str | None = None
        bq_loaded: list[str] = []
        bq_loaded_uris: list[str] = []
        missing_parquet: list[str] = []
        error_msg: str | None = None

        wave_local_dir = Path(local_work_root) / run_id / wave.wave_id
        scripts_dir = wave_local_dir / "scripts"
        pulled_dir = wave_local_dir / "artifacts"
        quarantine_root = wave_local_dir / f".quarantine_{wave.wave_id}"
        bq_norm_dir = wave_local_dir / "bq_normalized"
        per_run_kh = Path(local_work_root) / run_id / "iap_known_hosts"
        per_run_kh.parent.mkdir(parents=True, exist_ok=True)
        if not per_run_kh.exists():
            per_run_kh.touch(mode=0o600)
        scripts_dir.mkdir(parents=True, exist_ok=True)
        # Always wipe stale pulled_dir, quarantine_root & sibling bq_norm_dir before fresh artifacts
        _clean_directory_safely(pulled_dir)
        _clean_directory_safely(quarantine_root)
        _clean_directory_safely(bq_norm_dir)

        pre_existing = self.list_active_instances(recorded=recorded)
        if pre_existing and not self.dry_run:
            names = [str(i.get("name", "?")) for i in pre_existing]
            raise QuotaViolationError(
                f"Sequential wave isolation violated: {len(names)} active VM(s) exist before {wave.wave_id}: {names}"
            )

        exec_timeout = compute_safe_exec_timeout_s(wave)
        wave_failed = False

        try:
            for vm in wave.vms:
                attempted_vms.append(vm)
                used_fallback, _ = self.provision_vm(vm, recorded=recorded)
                created_vms.append(vm)
                turbo_fallbacks[vm.name] = used_fallback

            for vm in created_vms:
                self.wait_for_iap_ssh(vm, known_hosts_file=per_run_kh, recorded=recorded)
                if repo_bundle_tarball is not None:
                    self.stage_repo_bundle(
                        vm, repo_bundle_tarball, known_hosts_file=per_run_kh, recorded=recorded
                    )

            ordered_vms = sorted(
                created_vms, key=lambda v: 0 if v.role in {"sut", "cdm"} else 1
            )

            if wave.requires_two_vm_vpc:
                sut_vm = next(vm for vm in created_vms if vm.role == "sut")
                lg_vm = next(vm for vm in created_vms if vm.role == "loadgen")
                sut_internal_ip = self.get_internal_ip(sut_vm, recorded=recorded)

                sut_script = self._push_script(
                    sut_vm, wave, scripts_dir, recorded, known_hosts_file=per_run_kh
                )
                lg_script = self._push_script(
                    lg_vm, wave, scripts_dir, recorded, known_hosts_file=per_run_kh
                )

                auth_token = secrets.token_hex(32)
                token_local = scripts_dir / f".athena_l03_token_{wave.wave_id}"
                token_local.write_text(auth_token + "\n", encoding="utf-8")
                token_local.chmod(0o600)
                try:
                    for dest_vm in (sut_vm, lg_vm):
                        self._exec(
                            build_iap_scp_command(
                                str(token_local),
                                f"{dest_vm.name}:/var/tmp/.athena_l03_token",
                                zone=dest_vm.zone,
                                project_id=self.project_id,
                                recurse=False,
                                compress=False,
                                known_hosts_file=per_run_kh,
                            ),
                            timeout_s=120.0,
                            recorded=recorded,
                        )
                finally:
                    token_local.unlink(missing_ok=True)

                # Phase 1: Start SUT TLS daemons (h2_torture_origin + mcp_sdk/rust + TLS proxy)
                sut_start_exec = (
                    f"chmod +x /tmp/{shlex.quote(sut_script.name)} && "
                    f"SUT_PHASE=start bash /tmp/{shlex.quote(sut_script.name)}"
                )
                self._exec(
                    build_iap_ssh_command(
                        sut_vm.name,
                        sut_start_exec,
                        zone=sut_vm.zone,
                        project_id=self.project_id,
                        known_hosts_file=per_run_kh,
                    ),
                    timeout_s=min(1200.0, exec_timeout),
                    recorded=recorded,
                )

                # Phase 2 & 3: Stage SUT CA PEM to Load-Gen, run Load-Gen over TLS, ALWAYS stop SUT in finally
                try:
                    local_sut_ca = wave_local_dir / "sut_ca.pem"
                    self._exec(
                        build_iap_scp_command(
                            f"{sut_vm.name}:/var/tmp/athena_sut_tls/sut_ca.pem",
                            str(local_sut_ca),
                            zone=sut_vm.zone,
                            project_id=self.project_id,
                            recurse=False,
                            compress=False,
                            known_hosts_file=per_run_kh,
                        ),
                        timeout_s=120.0,
                        recorded=recorded,
                    )
                    if not self.dry_run and local_sut_ca.is_file():
                        ca_txt = local_sut_ca.read_text(encoding="utf-8", errors="replace")
                        if "BEGIN CERTIFICATE" not in ca_txt:
                            raise ManifestVerificationError(
                                f"Invalid SUT CA certificate pulled from {sut_vm.name}: {local_sut_ca}"
                            )
                    self._exec(
                        build_iap_scp_command(
                            str(local_sut_ca),
                            f"{lg_vm.name}:/var/tmp/athena_sut_ca.pem",
                            zone=lg_vm.zone,
                            project_id=self.project_id,
                            recurse=False,
                            compress=False,
                            known_hosts_file=per_run_kh,
                        ),
                        timeout_s=120.0,
                        recorded=recorded,
                    )
                    lg_exec = (
                        f"chmod +x /tmp/{shlex.quote(lg_script.name)} && "
                        f"SUT_INTERNAL_IP={shlex.quote(sut_internal_ip)} "
                        f"SUT_CA_PEM_PATH=/var/tmp/athena_sut_ca.pem "
                        f"bash /tmp/{shlex.quote(lg_script.name)}"
                    )
                    self._exec(
                        build_iap_ssh_command(
                            lg_vm.name,
                            lg_exec,
                            zone=lg_vm.zone,
                            project_id=self.project_id,
                            known_hosts_file=per_run_kh,
                        ),
                        timeout_s=exec_timeout,
                        recorded=recorded,
                    )
                finally:
                    sut_stop_exec = f"SUT_PHASE=stop bash /tmp/{shlex.quote(sut_script.name)}"
                    self._exec(
                        build_iap_ssh_command(
                            sut_vm.name,
                            sut_stop_exec,
                            zone=sut_vm.zone,
                            project_id=self.project_id,
                            known_hosts_file=per_run_kh,
                        ),
                        timeout_s=300.0,
                        allow_fail=True,
                        recorded=recorded,
                    )
            else:
                for vm in ordered_vms:
                    local_script = self._push_script(
                        vm, wave, scripts_dir, recorded, known_hosts_file=per_run_kh
                    )
                    remote_exec = (
                        f"chmod +x /tmp/{shlex.quote(local_script.name)} && "
                        f"bash /tmp/{shlex.quote(local_script.name)}"
                    )
                    ssh_cmd = build_iap_ssh_command(
                        vm.name,
                        remote_exec,
                        zone=vm.zone,
                        project_id=self.project_id,
                        known_hosts_file=per_run_kh,
                    )
                    self._exec(ssh_cmd, timeout_s=exec_timeout, recorded=recorded)

            for vm in ordered_vms:
                vm_pull_dir = pulled_dir if len(ordered_vms) == 1 else (pulled_dir / vm.role)
                vm_quarantine_dir = (
                    quarantine_root if len(ordered_vms) == 1 else (quarantine_root / vm.role)
                )
                _clean_directory_safely(vm_quarantine_dir)
                scp_pull = build_iap_scp_command(
                    f"{vm.name}:/var/tmp/athena_artifacts/*",
                    str(vm_quarantine_dir),
                    zone=vm.zone,
                    project_id=self.project_id,
                    recurse=True,
                    compress=True,
                    known_hosts_file=per_run_kh,
                )
                self._exec(scp_pull, timeout_s=600.0, recorded=recorded)
                if not self.dry_run:
                    role_verified = verify_sha256_manifest(vm_quarantine_dir)
                    vm_pull_dir.parent.mkdir(parents=True, exist_ok=True)
                    _clean_directory_safely(vm_pull_dir)
                    vm_pull_dir.rmdir()
                    vm_quarantine_dir.rename(vm_pull_dir)
                    prefix = "" if len(ordered_vms) == 1 else f"{vm.role}/"
                    for rel_path, digest_hex in role_verified.items():
                        verified_artifacts[f"{prefix}{rel_path}"] = digest_hex
        except Exception as exc:
            wave_failed = True
            error_msg = str(exc)
            raise
        finally:
            if quarantine_root.exists() and not quarantine_root.is_symlink():
                shutil.rmtree(quarantine_root, ignore_errors=True)
            if attempted_vms:
                deleted_names = self._delete_vms_resilient(attempted_vms, recorded=recorded)
            try:
                orphans_raw = self.verify_zero_orphan_vms(recorded=recorded)
                orphan_names = [str(item.get("name", "?")) for item in orphans_raw]
            except Exception as orphan_exc:
                orphan_names = [f"orphan_check_error:{orphan_exc}"]

            if wave_failed:
                elapsed_fail_s = max(0.0, self.clock() - t0)
                fail_receipt = WaveReceipt(
                    run_id=run_id,
                    wave_id=wave.wave_id,
                    status="failed",
                    started_at_utc=started_utc,
                    finished_at_utc=dt.datetime.now(dt.timezone.utc).isoformat(),
                    elapsed_s=round(elapsed_fail_s, 3),
                    vms_requested=[vm.name for vm in wave.vms],
                    vms_deleted=deleted_names,
                    orphan_vms_after_cleanup=orphan_names,
                    turbo_mode_fallback_used=turbo_fallbacks,
                    verified_artifacts=verified_artifacts,
                    gcs_uri=None,
                    bq_loaded_tables=[],
                    bq_loaded_uris=[],
                    missing_parquet_tables=list(wave.expected_parquet_tables),
                    estimated_cost_usd=estimate_wave_cost_usd(wave),
                    actual_runtime_cost_usd_est=estimate_wave_cost_usd(
                        wave, hours_override=elapsed_fail_s / 3600.0
                    ),
                    commands_recorded=recorded,
                    error=error_msg,
                )
                (wave_local_dir / f"receipt_{wave.wave_id}.json").write_text(
                    json.dumps(asdict(fail_receipt), indent=2, sort_keys=True), encoding="utf-8"
                )

        if orphan_names and not self.dry_run:
            raise OrchestratorError(
                f"Orphan VM cleanup verification failed after {wave.wave_id}: {orphan_names}"
            )

        # Discover & BigQuery-normalize ALL present Parquet files across single-VM, sut/, AND loadgen/
        # Stage normalized Parquet strictly in sibling `bq_norm_dir` OUTSIDE `pulled_dir` so
        # `verify_sha256_manifest(pulled_dir)` stays intact after normalization.
        bq_load_plan: list[tuple[str, str]] = []
        has_normalized_parquet = False
        if load_to_bq and upload_to_gcs:
            for tbl in wave.expected_parquet_tables:
                if self.dry_run:
                    if wave.requires_two_vm_vpc:
                        bq_load_plan.append((tbl, f"sut/parquet/{tbl}.parquet"))
                        bq_load_plan.append((tbl, f"loadgen/parquet/{tbl}.parquet"))
                    else:
                        bq_load_plan.append((tbl, f"parquet/{tbl}.parquet"))
                    continue

                candidates = [
                    ("", pulled_dir / "parquet" / f"{tbl}.parquet"),
                    ("sut/", pulled_dir / "sut" / "parquet" / f"{tbl}.parquet"),
                    ("loadgen/", pulled_dir / "loadgen" / "parquet" / f"{tbl}.parquet"),
                ]
                matched_any = False
                for role_prefix, cand in candidates:
                    if not cand.is_file():
                        continue
                    matched_any = True
                    compat_ok, _issues = validate_parquet_bq_compatibility(cand, tbl)
                    if compat_ok:
                        rel_uri = cand.relative_to(pulled_dir).as_posix()
                    else:
                        norm_subpath = f"{role_prefix}{tbl}.parquet"
                        norm_dest = bq_norm_dir / norm_subpath
                        normalize_parquet_for_bigquery(cand, tbl, out_path=norm_dest)
                        rel_uri = f"bq_normalized/{norm_subpath}"
                        has_normalized_parquet = True
                    bq_load_plan.append((tbl, rel_uri))
                if not matched_any:
                    missing_parquet.append(tbl)

        if upload_to_gcs:
            gcs_uri = f"{GCS_ARCHIVE_BUCKET}/plane3/{run_id}/{wave.wave_id}"
            upload_cmd = build_gcs_upload_command(
                pulled_dir, gcs_uri, project_id=self.project_id
            )
            self._exec(upload_cmd, timeout_s=600.0, recorded=recorded)
            if has_normalized_parquet:
                norm_upload_cmd = build_gcs_upload_command(
                    bq_norm_dir,
                    f"{gcs_uri.rstrip('/')}/bq_normalized",
                    project_id=self.project_id,
                )
                self._exec(norm_upload_cmd, timeout_s=600.0, recorded=recorded)

        if load_to_bq and gcs_uri:
            for tbl, rel_uri in bq_load_plan:
                pq_uri = f"{gcs_uri.rstrip('/')}/{rel_uri}"
                bq_cmd = build_bq_load_command(tbl, pq_uri, project_id=self.project_id)
                self._exec(bq_cmd, timeout_s=300.0, recorded=recorded)
                bq_loaded_uris.append(pq_uri)
                if tbl not in bq_loaded:
                    bq_loaded.append(tbl)

        elapsed_s = max(0.0, self.clock() - t0)
        finished_utc = dt.datetime.now(dt.timezone.utc).isoformat()
        est_usd = estimate_wave_cost_usd(wave)
        act_usd = estimate_wave_cost_usd(wave, hours_override=elapsed_s / 3600.0)
        logger.info(
            "Wave %s finished (%s): estimated_cost_usd=$%.4f actual_runtime_cost_usd_est=$%.4f elapsed_s=%.2f",
            wave.wave_id,
            "dry_run" if self.dry_run else "completed",
            est_usd,
            act_usd,
            elapsed_s,
        )
        receipt = WaveReceipt(
            run_id=run_id,
            wave_id=wave.wave_id,
            status="dry_run" if self.dry_run else "completed",
            started_at_utc=started_utc,
            finished_at_utc=finished_utc,
            elapsed_s=round(elapsed_s, 3),
            vms_requested=[vm.name for vm in wave.vms],
            vms_deleted=deleted_names,
            orphan_vms_after_cleanup=orphan_names,
            turbo_mode_fallback_used=turbo_fallbacks,
            verified_artifacts=verified_artifacts,
            gcs_uri=gcs_uri,
            bq_loaded_tables=bq_loaded,
            bq_loaded_uris=bq_loaded_uris,
            missing_parquet_tables=missing_parquet,
            estimated_cost_usd=est_usd,
            actual_runtime_cost_usd_est=act_usd,
            commands_recorded=recorded,
            error=error_msg,
        )
        receipt_path = wave_local_dir / f"receipt_{wave.wave_id}.json"
        receipt_path.write_text(json.dumps(asdict(receipt), indent=2, sort_keys=True), encoding="utf-8")
        return receipt

    def run_campaign(
        self,
        *,
        run_id: str,
        wave_ids: Sequence[str] = ("W1", "W2", "W3", "W4", "W5"),
        local_work_root: Path = Path("plane3_runs"),
        ensure_wave0: bool = True,
        repo_bundle_tarball: Path | None = None,
        budget_cap_usd: float | None = None,
    ) -> dict[str, Any]:
        """Run selected Plane-3 waves strictly sequentially with consolidated cost & audit report."""
        canonical_wave_ids, resolved_plans = _resolve_requested_wave_plans(
            run_id, wave_ids, zone=self.zone, c4a_zone=self.c4a_zone, include_cloudrun=False
        )
        wave_ids = canonical_wave_ids
        plans = {k: v for k, v in resolved_plans.items() if isinstance(v, WavePlan)}

        effective_cap = (
            self.budget_cap_usd
            if budget_cap_usd is None
            else _validate_budget_cap(budget_cap_usd)
        )
        planned_total_est_usd = round(sum(estimate_wave_cost_usd(plans[w]) for w in wave_ids), 4)
        logger.info(
            "Starting Plane-3 campaign run_id=%s waves=%s planned_total_est_usd=$%.4f budget_cap_usd=%s",
            run_id,
            ",".join(wave_ids),
            planned_total_est_usd,
            "unbounded" if effective_cap is None else f"${effective_cap:.4f}",
        )

        wave0_report = self.ensure_wave0_ready() if ensure_wave0 else None
        receipts: list[dict[str, Any]] = []
        cost_log: list[dict[str, Any]] = []
        total_est_usd = 0.0
        total_actual_usd = 0.0

        for wid in wave_ids:
            plan = plans[wid]
            wave_est = estimate_wave_cost_usd(plan)
            projected_spend = round(total_actual_usd + wave_est, 6)
            if effective_cap is not None and projected_spend > effective_cap:
                raise BudgetExceededError(
                    f"Refusing to launch wave {wid}: projected spend ${projected_spend:.4f} "
                    f"(spent ${total_actual_usd:.4f} + wave_est ${wave_est:.4f}) exceeds "
                    f"--budget-cap-usd=${effective_cap:.4f}."
                )
            receipt = self.run_wave(
                plan,
                run_id=run_id,
                local_work_root=local_work_root,
                repo_bundle_tarball=repo_bundle_tarball,
            )
            receipts.append(asdict(receipt))
            total_est_usd = round(total_est_usd + receipt.estimated_cost_usd, 4)
            total_actual_usd = round(total_actual_usd + receipt.actual_runtime_cost_usd_est, 4)
            cost_log.append(
                {
                    "wave_id": wid,
                    "estimated_cost_usd": receipt.estimated_cost_usd,
                    "actual_runtime_cost_usd_est": receipt.actual_runtime_cost_usd_est,
                    "cumulative_estimated_usd": total_est_usd,
                    "cumulative_actual_runtime_usd_est": total_actual_usd,
                }
            )
            if effective_cap is not None and total_actual_usd > effective_cap:
                raise BudgetExceededError(
                    f"Campaign actual spend ${total_actual_usd:.4f} exceeded --budget-cap-usd=${effective_cap:.4f} after wave {wid}."
                )

        summary = {
            "run_id": run_id,
            "project_id": self.project_id,
            "region": self.region,
            "zone": self.zone,
            "dry_run": self.dry_run,
            "budget_cap_usd": effective_cap,
            "budget_unbounded": effective_cap is None,
            "planned_total_estimated_cost_usd": planned_total_est_usd,
            "quotas": asdict(self.quotas),
            "wave0": wave0_report,
            "waves": receipts,
            "cost_log": cost_log,
            "total_estimated_cost_usd": round(total_est_usd, 4),
            "total_actual_runtime_cost_usd_est": round(total_actual_usd, 4),
        }
        out_dir = Path(local_work_root) / run_id
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "plane3_campaign_summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
        )
        return summary


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Athena-Bench v5 Plane-3 GCP Orchestrator")
    parser.add_argument("--run-id", default="plane3-v5-plan")
    parser.add_argument("--zone", default=DEFAULT_ZONE)
    parser.add_argument("--c4a-zone", default=DEFAULT_C4A_ZONE)
    parser.add_argument("--waves", default="W1,W2,W3,W4,W5")
    parser.add_argument("--work-root", default="plane3_runs")
    parser.add_argument("--repo-bundle", default="", help="Optional .tar.gz repo bundle staged via IAP-SCP")
    parser.add_argument(
        "--budget-cap-usd",
        type=float,
        default=None,
        help="Optional hard USD spend cap (default: unbounded/None; exact USD always logged)",
    )
    parser.add_argument("--dry-run", action="store_true", help="Plan and emit commands without live GCP calls")
    parser.add_argument("--skip-wave0", action="store_true")
    parser.add_argument("--print-plan-json", action="store_true")
    args = parser.parse_args(argv)

    cap = _validate_budget_cap(args.budget_cap_usd)
    raw_wave_ids = [w.strip() for w in args.waves.split(",") if w.strip()]
    if args.print_plan_json:
        canonical_ids, plans = _resolve_requested_wave_plans(
            args.run_id,
            raw_wave_ids,
            zone=args.zone,
            c4a_zone=args.c4a_zone,
            include_cloudrun=True,
        )
        payload: dict[str, Any] = {}
        for wid in canonical_ids:
            plan_obj = plans[wid]
            if isinstance(plan_obj, CloudRunWavePlan):
                payload[wid] = {
                    "title": plan_obj.title,
                    "wave_type": "cloud_run",
                    "estimated_cost_usd": plan_obj.estimated_cost_usd,
                    "budget_cap_usd": cap,
                    "image_uri": plan_obj.image_uri,
                    "dockerfile_relpath": plan_obj.dockerfile_relpath,
                    "driver_script_relpath": plan_obj.driver_script_relpath,
                    "direct_vpc_service_name": plan_obj.direct_vpc_service_name,
                    "default_egress_service_name": plan_obj.default_egress_service_name,
                    "network": plan_obj.network,
                    "subnet": plan_obj.subnet,
                    "labels": list(plan_obj.labels),
                    "commands": {k: list(v) for k, v in plan_obj.commands.items()},
                }
            else:
                payload[wid] = {
                    "title": plan_obj.title,
                    "quotas_used": validate_wave_quotas(plan_obj),
                    "estimated_cost_usd": estimate_wave_cost_usd(plan_obj),
                    "safe_exec_timeout_s": compute_safe_exec_timeout_s(plan_obj),
                    "budget_cap_usd": cap,
                    "vms": [asdict(vm) for vm in plan_obj.vms],
                    "create_commands": [build_vm_create_command(vm) for vm in plan_obj.vms],
                }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    wave_ids = raw_wave_ids

    orch = Plane3Orchestrator(zone=args.zone, c4a_zone=args.c4a_zone, dry_run=args.dry_run, budget_cap_usd=cap)
    bundle = Path(args.repo_bundle) if args.repo_bundle else None
    summary = orch.run_campaign(
        run_id=args.run_id,
        wave_ids=wave_ids,
        local_work_root=Path(args.work_root),
        ensure_wave0=not args.skip_wave0,
        repo_bundle_tarball=bundle,
        budget_cap_usd=cap,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
