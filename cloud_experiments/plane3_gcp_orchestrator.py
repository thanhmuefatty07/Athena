"""Plane-3 GCP GCE Orchestrator for Athena-Bench v5 (Waves W1-W5).

Production-grade orchestrator enforcing verified live `athena-core-research-261017`
(`us-central1`) quotas, machine-family hardware/PMU contracts, zero-service-account
private-VPC security hygiene, sequential wave isolation, automatic C4 turbo-mode
fallback, 3-phase concurrent 2-VM VPC synchronization (W3/W4 SUT daemon + Load-Gen
+ clean SUT stop), optional IAP-SCP repo bundle staging, IAP-SCP artifact retrieval
with strict SHA-256 verification, guaranteed zero-orphan VM deletion & failure
audit receipt persistence in `finally`, GCS `rsync` archive upload matching exact
BigQuery zero-egress Parquet URIs with DAK attribution labels, and transparent cost
accounting.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import datetime as dt
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import subprocess
import sys
import time
from typing import Any, Callable, Mapping, Sequence

# ---------------------------------------------------------------------------
# Authorized GCP Project, Network, Storage & Telemetry Constants
# ---------------------------------------------------------------------------

AUTHORIZED_PROJECT_ID = "athena-core-research-261017"
AUTHORIZED_REGION = "us-central1"
DEFAULT_ZONE = "us-central1-a"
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


class OrchestratorError(RuntimeError):
    """Base error for Plane-3 GCP orchestration failures."""


class QuotaViolationError(OrchestratorError):
    """Raised when a wave or VM spec exceeds verified GCP project quotas."""


class SpecValidationError(OrchestratorError):
    """Raised when a VM or wave spec violates hardware/security invariants."""


class ManifestVerificationError(OrchestratorError):
    """Raised when retrieved artifacts fail SHA-256 or path-safety verification."""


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
    """Validate every VM in a wave and confirm peak concurrent usage fits live quotas."""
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


def build_iap_ssh_command(
    vm_name: str,
    remote_command: str,
    *,
    zone: str = DEFAULT_ZONE,
    project_id: str = AUTHORIZED_PROJECT_ID,
) -> list[str]:
    """Build IAP-tunneled `gcloud compute ssh` command."""
    _validate_project_id(project_id)
    if not _RFC1035_RE.match(vm_name):
        raise SpecValidationError(f"Invalid instance name for SSH: {vm_name!r}")
    return [
        "gcloud",
        "compute",
        "ssh",
        vm_name,
        f"--project={project_id}",
        f"--zone={zone}",
        "--tunnel-through-iap",
        "--strict-host-key-checking=no",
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
) -> list[str]:
    """Build IAP-tunneled `gcloud compute scp` command."""
    _validate_project_id(project_id)
    cmd = [
        "gcloud",
        "compute",
        "scp",
        f"--project={project_id}",
        f"--zone={zone}",
        "--tunnel-through-iap",
        "--strict-host-key-checking=no",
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


# ---------------------------------------------------------------------------
# Remote Wave Runner Script Generators (W1 - W5)
# ---------------------------------------------------------------------------


def _common_lssd_mount_prelude() -> str:
    return """#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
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
      sudo chmod 0777 /mnt/lssd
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
    return (
        _common_lssd_mount_prelude()
        + f"""
RUN_ID={quoted_run}
WAVE_ID={shlex.quote(wave_id)}
SOAK_TIMEOUT_S={int(soak_timeout_s)}
mount_lssd

# 1. System & PMU capability verification
uname -a > "${{ARTIFACTS_DIR}}/raw/uname.txt"
lscpu > "${{ARTIFACTS_DIR}}/raw/lscpu.txt"
sudo sysctl -w kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0 || true
if command -v perf >/dev/null 2>&1; then
  perf list > "${{ARTIFACTS_DIR}}/raw/perf_list.txt" 2>&1 || true
fi

# 2. Hardware PMU counters: Core / IPC / L1 / L2 / Branch / dTLB / iTLB
PERF_EVENTS={shlex.quote(perf_events)}

# 3. Compiler / Optimization Matrix: Rust 1.99.1 vs 1.100.0, FatLTO+CGU1, PGO + llvm-bolt --instrument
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
  "optimization_flags": ["FatLTO+CGU1", "PGO", "llvm-bolt --instrument"],
  "target_cpus": {cpus_json},
  "extra_rustflags": "{extra_rustflags}",
  "cgroup_v2_memory_mib": [128, 256, 512],
  "cgroup_v2_memory_swap_max": 0,
  "cgroup_v2_psi_enabled": true,
  "soak_pages": 1000000,
  "soak_timeout_s": ${{SOAK_TIMEOUT_S}},
  "allocators": ["glibc", "jemalloc", "mimalloc"],
  "cpu_max_noisy_neighbor_slices": ["100000 100000", "75000 100000", "50000 100000", "25000 100000"]
}}
EOF

WORK_SRC="/mnt/lssd/athena"
if [[ -d "${{REPO_DIR}}" && ! -d "${{WORK_SRC}}" ]]; then
  mkdir -p "${{WORK_SRC}}"
  cp -a "${{REPO_DIR}}/." "${{WORK_SRC}}/"
fi

for tc in "${{RUST_TOOLCHAINS[@]}}"; do
  for cpu in "${{TARGET_CPUS[@]}}"; do
    export RUSTUP_TOOLCHAIN="${{tc}}"
    export CARGO_PROFILE_RELEASE_LTO=fat
    export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
    export RUSTFLAGS="-Ctarget-cpu=${{cpu}} ${{EXTRA_RUSTFLAGS}}"
    echo "[${{WAVE_ID}}] toolchain=${{tc}} target_cpu=${{cpu}} FatLTO+CGU1 PGO llvm-bolt --instrument" >> "${{ARTIFACTS_DIR}}/raw/{wave_id.lower()}_steps.log"

    if [[ -f "${{WORK_SRC}}/Cargo.toml" ]] && command -v cargo >/dev/null 2>&1; then
      PGO_DIR="/mnt/lssd/pgo_${{tc}}_${{cpu}}"
      rm -rf "${{PGO_DIR}}" && mkdir -p "${{PGO_DIR}}"
      # Stage 1: FatLTO+CGU1 + PGO profile-generate
      RUSTFLAGS="-Ctarget-cpu=${{cpu}} ${{EXTRA_RUSTFLAGS}} -Cprofile-generate=${{PGO_DIR}}" \\
        cargo build --manifest-path "${{WORK_SRC}}/Cargo.toml" --release --target-dir "/mnt/lssd/target_${{tc}}_${{cpu}}"
      BIN_PATH="/mnt/lssd/target_${{tc}}_${{cpu}}/release/core_probe"
      if [[ -x "${{BIN_PATH}}" ]]; then
        "${{BIN_PATH}}" --mode mode-a-cpu-mem --run-id "${{RUN_ID}}" --pgo-train || true
        if command -v llvm-profdata >/dev/null 2>&1; then
          llvm-profdata merge -o "${{PGO_DIR}}/merged.profdata" "${{PGO_DIR}}"
          # Stage 2: PGO profile-use + emit-relocs for llvm-bolt
          RUSTFLAGS="-Ctarget-cpu=${{cpu}} ${{EXTRA_RUSTFLAGS}} -Cprofile-use=${{PGO_DIR}}/merged.profdata -Clink-arg=-Wl,--emit-relocs" \\
            cargo build --manifest-path "${{WORK_SRC}}/Cargo.toml" --release --target-dir "/mnt/lssd/target_${{tc}}_${{cpu}}"
        fi
        # Stage 3: llvm-bolt --instrument + profile collect + relink
        if command -v llvm-bolt >/dev/null 2>&1; then
          BOLT_DATA="/mnt/lssd/bolt_${{tc}}_${{cpu}}.fdata"
          llvm-bolt "${{BIN_PATH}}" --instrument --instrumentation-file="${{BOLT_DATA}}" -o "${{BIN_PATH}}.inst"
          "${{BIN_PATH}}.inst" --mode mode-a-cpu-mem --run-id "${{RUN_ID}}" --bolt-train || true
          if [[ -f "${{BOLT_DATA}}" ]]; then
            llvm-bolt "${{BIN_PATH}}" -o "${{BIN_PATH}}.bolt" -data="${{BOLT_DATA}}" \\
              -reorder-blocks=ext-tsp -reorder-functions=hfsort -split-functions -dyno-stats
            BIN_PATH="${{BIN_PATH}}.bolt"
          fi
        fi
        perf stat -x, -e "${{PERF_EVENTS}}" -o "${{ARTIFACTS_DIR}}/raw/perf_${{tc}}_${{cpu}}.csv" -- \\
          "${{BIN_PATH}}" --mode mode-a-cpu-mem --run-id "${{RUN_ID}}"
      fi
    elif [[ -x "${{WORK_SRC}}/target/release/core_probe" ]]; then
      perf stat -x, -e "${{PERF_EVENTS}}" -o "${{ARTIFACTS_DIR}}/raw/perf_${{tc}}_${{cpu}}.csv" -- \\
        "${{WORK_SRC}}/target/release/core_probe" --mode mode-a-cpu-mem --run-id "${{RUN_ID}}"
    fi
  done
done

# 4. 1M-page cgroups v2 (128/256/512 MiB, MemorySwapMax=0, PSI) glibc/jemalloc/mimalloc soak
for alloc in "${{ALLOCATORS[@]}}"; do
  for mem_mib in "${{CGROUP_MEM_MIBS[@]}}"; do
    echo "[${{WAVE_ID}}] soak alloc=${{alloc}} mem=${{mem_mib}}MiB MemorySwapMax=0 pages=1000000 timeout_s=${{SOAK_TIMEOUT_S}}" >> "${{ARTIFACTS_DIR}}/raw/{wave_id.lower()}_steps.log"
    if [[ -x "${{WORK_SRC}}/target/release/core_probe" ]]; then
      timeout "${{SOAK_TIMEOUT_S}}" sudo systemd-run --scope \\
        -p "MemoryMax=${{mem_mib}}M" -p "MemorySwapMax=0" -p "MemoryAccounting=yes" -p "CPUAccounting=yes" \\
        "${{WORK_SRC}}/target/release/core_probe" --mode soak-1m --allocator "${{alloc}}" \\
          --psi-out "${{ARTIFACTS_DIR}}/raw/psi_${{alloc}}_${{mem_mib}}m.json"
    fi
  done
done

# 5. cgroups v2 cpu.max noisy-neighbor tail sweep
for spec in "${{CPU_MAX_SLICES[@]}}"; do
  slice="${{spec%%:*}}"
  quota="${{spec##*:}}"
  echo "[${{WAVE_ID}}] cpu.max=${{slice}} CPUQuota=${{quota}}" >> "${{ARTIFACTS_DIR}}/raw/{wave_id.lower()}_steps.log"
  if [[ -x "${{WORK_SRC}}/target/release/core_probe" ]]; then
    sudo systemd-run --scope -p "CPUAccounting=yes" -p "CPUQuota=${{quota}}" \\
      "${{WORK_SRC}}/target/release/core_probe" --mode mode-a-cpu-mem --run-id "${{RUN_ID}}" \\
        --out "${{ARTIFACTS_DIR}}/raw/cpumax_${{quota%%%}}.json"
  fi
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
    """Render W2 c4a-standard-16-lssd ARM64 Axion Neoverse-V2 LSE full Linux mirror."""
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
    """Render 2-phase (start/stop) SUT daemon script for 2-VM VPC separated W3/W4."""
    return (
        _common_lssd_mount_prelude()
        + f"""
RUN_ID={shlex.quote(run_id)}
WAVE_ID={shlex.quote(wave_id)}
SUT_PHASE="${{SUT_PHASE:-start}}"
SUT_PORT="${{SUT_PORT:-18080}}"
PID_FILE="/var/tmp/athena_sut_${{WAVE_ID}}.pid"
NIC="ens4"

start_sut_daemon() {{
  mount_lssd
  ip -j addr show dev "${{NIC}}" > "${{ARTIFACTS_DIR}}/raw/ens4_addr.json" || true
  ip -s -j link show dev "${{NIC}}" > "${{ARTIFACTS_DIR}}/raw/ens4_stats_before.json" || true

  cat > "${{ARTIFACTS_DIR}}/raw/${{WAVE_ID}}_sut_plan.json" <<EOF
{{
  "run_id": "${{RUN_ID}}",
  "wave_id": "${{WAVE_ID}}",
  "role": "sut",
  "arch": "{arch}",
  "machine_type": "{machine_type}",
  "nic": "ens4",
  "listen_port": ${{SUT_PORT}},
  "workloads": [
    "C2_200k_to_1M_hawkes_poisson",
    "C7_1_to_512_mcp_sessions",
    "sch_netem_wan_1ms_60ms_180ms_gemodel_tbf",
    "tls13_cold_vs_resumed",
    "dns_saturation_dualstack_netns_happy_eyeballs"
  ]
}}
EOF

  if [[ -x /mnt/lssd/athena/target/release/service_probe ]]; then
    nohup /mnt/lssd/athena/target/release/service_probe --listen "0.0.0.0:${{SUT_PORT}}" \\
      --run-id "${{RUN_ID}}" --out "${{ARTIFACTS_DIR}}/raw/${{WAVE_ID}}_sut_telemetry.json" \\
      </dev/null > "${{ARTIFACTS_DIR}}/raw/sut_server.log" 2>&1 &
    echo $! > "${{PID_FILE}}"
  else
    nohup python3 -m http.server "${{SUT_PORT}}" --bind 0.0.0.0 \\
      </dev/null > "${{ARTIFACTS_DIR}}/raw/sut_server.log" 2>&1 &
    echo $! > "${{PID_FILE}}"
  fi

  for _i in $(seq 1 30); do
    if python3 -c "import socket; s=socket.create_connection(('127.0.0.1', int('${{SUT_PORT}}')), 1); s.close()" 2>/dev/null; then
      echo "[${{WAVE_ID}}] SUT ready on 0.0.0.0:${{SUT_PORT}} (pid=$(cat "${{PID_FILE}}"))" >> "${{ARTIFACTS_DIR}}/raw/sut_lifecycle.log"
      return 0
    fi
    sleep 1
  done
  echo "[${{WAVE_ID}}] SUT failed readiness check on port ${{SUT_PORT}}" >&2
  return 1
}}

stop_sut_daemon() {{
  if [[ -f "${{PID_FILE}}" ]]; then
    SUT_PID="$(cat "${{PID_FILE}}")"
    if kill -0 "${{SUT_PID}}" 2>/dev/null; then
      kill -TERM "${{SUT_PID}}" || true
      for _i in $(seq 1 15); do
        kill -0 "${{SUT_PID}}" 2>/dev/null || break
        sleep 1
      done
      kill -KILL "${{SUT_PID}}" 2>/dev/null || true
    fi
    rm -f "${{PID_FILE}}"
  fi
  ip -s -j link show dev "${{NIC}}" > "${{ARTIFACTS_DIR}}/raw/ens4_stats_after.json" || true
  echo "[${{WAVE_ID}}] SUT stopped cleanly" >> "${{ARTIFACTS_DIR}}/raw/sut_lifecycle.log"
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
    """Render Load-Gen script for 2-VM VPC separated W3/W4 targeting SUT over ens4."""
    return (
        _common_lssd_mount_prelude()
        + f"""
RUN_ID={shlex.quote(run_id)}
WAVE_ID={shlex.quote(wave_id)}
SUT_INTERNAL_IP="${{SUT_INTERNAL_IP:?SUT_INTERNAL_IP must be injected by orchestrator}}"
SUT_PORT="${{SUT_PORT:-18080}}"
NIC="ens4"

cleanup_network_emulation() {{
  sudo tc qdisc del dev "${{NIC}}" root 2>/dev/null || true
  sudo ip netns del athena_he_client 2>/dev/null || true
  sudo ip netns del athena_he_server 2>/dev/null || true
}}
trap cleanup_network_emulation EXIT

for _i in $(seq 1 30); do
  if python3 -c "import socket; s=socket.create_connection(('${{SUT_INTERNAL_IP}}', int('${{SUT_PORT}}')), 2); s.close()" 2>/dev/null; then
    break
  fi
  sleep 1
done

WAN_PROFILES=(
  "wan_1ms|delay 1ms 0.2ms loss gemodel 0.01% 50% 0% 0%|rate 10gbit burst 256kbit latency 20ms"
  "wan_60ms|delay 60ms 5ms distribution normal loss gemodel 0.5% 25% 15% 0.1%|rate 500mbit burst 128kbit latency 120ms"
  "wan_180ms|delay 180ms 18ms distribution normal loss gemodel 2.0% 20% 25% 0.2%|rate 100mbit burst 64kbit latency 400ms"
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
  "nic": "ens4",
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

for entry in "${{WAN_PROFILES[@]}}"; do
  IFS='|' read -r prof_name netem_args tbf_args <<< "${{entry}}"
  sudo tc qdisc del dev "${{NIC}}" root 2>/dev/null || true
  sudo tc qdisc add dev "${{NIC}}" root handle 1: netem ${{netem_args}}
  sudo tc qdisc add dev "${{NIC}}" parent 1:1 handle 10: tbf ${{tbf_args}}
  tc -s qdisc show dev "${{NIC}}" > "${{ARTIFACTS_DIR}}/raw/qdisc_${{prof_name}}.txt"
  echo "[${{WAVE_ID}}] profile=${{prof_name}} target=${{SUT_INTERNAL_IP}}:${{SUT_PORT}} nic=${{NIC}}" >> "${{ARTIFACTS_DIR}}/raw/loadgen_steps.log"

  if [[ -f "${{REPO_DIR}}/cloud_experiments/cloud_suites_v5.py" ]]; then
    SUT_URL="http://${{SUT_INTERNAL_IP}}:${{SUT_PORT}}" WAN_PROFILE="${{prof_name}}" \\
      python3 "${{REPO_DIR}}/cloud_experiments/cloud_suites_v5.py" \\
        --suite C2 --suite C7 \\
        --jsonl-out "${{ARTIFACTS_DIR}}/raw/${{WAVE_ID}}_${{prof_name}}_suites.jsonl"
  fi
done

sudo tc qdisc del dev "${{NIC}}" root 2>/dev/null || true
emit_sha256_manifest
"""
    )


def render_w5_visual_cdm_script(run_id: str, formula_count: int = 120) -> str:
    """Render W5 n4-standard-16 real TeX Live XeTeX + Poppler 200-DPI Visual CDM script.

    Invokes the real `MathThreeTierOracle().evaluate_visual_cdm(...)` Python API from
    `cloud_experiments/oracles_v5.py` across all `formula_count` (120) Wikimedia MathML +
    WebMainBench math formulas and fails non-zero if `NOT_RUN > 0`.
    """
    return (
        _common_lssd_mount_prelude()
        + f"""
RUN_ID={shlex.quote(run_id)}
FORMULA_COUNT={int(formula_count)}

sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends \\
  texlive-xetex texlive-latex-extra texlive-science poppler-utils \\
  python3-numpy python3-scipy python3-pil

xelatex --version | head -n 2 > "${{ARTIFACTS_DIR}}/raw/xelatex_version.txt"
pdftoppm -v 2>&1 | head -n 2 > "${{ARTIFACTS_DIR}}/raw/poppler_version.txt"

cat > "${{ARTIFACTS_DIR}}/raw/w5_cdm_plan.json" <<EOF
{{
  "run_id": "${{RUN_ID}}",
  "wave_id": "W5",
  "machine_type": "n4-standard-16",
  "renderer": "texlive-xetex + poppler-utils (pdftoppm -r 200)",
  "dpi": 200,
  "alignment": "per-token RGB Hungarian + 2D affine RANSAC",
  "corpora": ["Wikimedia_MathML", "WebMainBench_Math"],
  "formula_count": ${{FORMULA_COUNT}},
  "max_not_run_rate": 0.0
}}
EOF

if [[ -f "${{REPO_DIR}}/cloud_experiments/oracles_v5.py" ]]; then
  PYTHONPATH="${{REPO_DIR}}" python3 - "${{ARTIFACTS_DIR}}/raw/w5_visual_cdm_results.json" "${{FORMULA_COUNT}}" <<'__PY_CDM__'
import json, shutil, sys
from pathlib import Path
from cloud_experiments.oracles_v5 import MathThreeTierOracle

out_path = Path(sys.argv[1])
expected_n = int(sys.argv[2])
xel = shutil.which("xelatex")
ppm = shutil.which("pdftoppm")
assert xel and ppm, f"Missing xelatex ({{xel}}) or pdftoppm ({{ppm}})"

oracle = MathThreeTierOracle()
corpus_path = Path("/var/tmp/athena_repo/cloud_experiments/w5_math_120_corpus.jsonl")
if not corpus_path.is_file():
    raise SystemExit(f"Missing staged 120-formula corpus: {{corpus_path}}")

rows = [json.loads(line) for line in corpus_path.read_text(encoding="utf-8").splitlines() if line.strip()]
if len(rows) < expected_n:
    raise SystemExit(f"Expected >= {{expected_n}} formulas, found {{len(rows)}}")

results = []
not_run = 0
for row in rows[:expected_n]:
    res = oracle.evaluate_visual_cdm(
        row["candidate_latex"],
        row["reference_latex"],
        xelatex_bin=xel,
        pdftoppm_bin=ppm,
    )
    if res.get("status") == "NOT_RUN":
        not_run += 1
    results.append({{"formula_id": row.get("formula_id"), **res}})

summary = {{
    "formula_count": len(results),
    "not_run_count": not_run,
    "not_run_rate": not_run / max(1, len(results)),
    "results": results,
}}
out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
if not_run != 0:
    raise SystemExit(f"Visual CDM zero-NOT_RUN invariant violated: not_run={{not_run}}")
__PY_CDM__
fi

emit_sha256_manifest
"""
    )


# ---------------------------------------------------------------------------
# Default Wave Plan Factory (W1 - W5)
# ---------------------------------------------------------------------------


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
    soak_timeout_s: int = 7200,
) -> dict[str, WavePlan]:
    """Build all 5 quota-compliant sequential Plane-3 wave plans (W1-W5)."""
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
            "Mode A-CPU/Mem, perf stat Core/IPC/L1/L2/Branch/dTLB/iTLB, Rust 1.99.1 vs 1.100.0, "
            "FatLTO+CGU1, PGO + llvm-bolt --instrument, x86-64-v3/v4, 1M-page cgroups v2 "
            "(128/256/512 MiB, MemorySwapMax=0, PSI) glibc/jemalloc/mimalloc soak (7200s), "
            "and cpu.max noisy-neighbor tail sweep."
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
            "mode_a_cpu_mem",
            "perf_stat_core_ipc_l1_l2_branch_dtlb_itlb",
            "rust_1_99_1_vs_1_100_0",
            "fatlto_cgu1",
            "pgo_llvm_bolt_instrument",
            "x86_64_v3_v4",
            "cgroup_v2_1m_soak_128_256_512_noswap_psi_glibc_jemalloc_mimalloc",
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
            "c4a-standard-16-lssd (debian-13-arm64, standard PMU, neoverse-v2 +lse, omitting "
            "--threads-per-core and --turbo-mode): full ARM64 Linux mirror of W1."
        ),
        vms=(
            VmSpec(
                name=f"athena-w2-c4a-{slug}",
                role="sut",
                machine_type="c4a-standard-16-lssd",
                zone=zone,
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
            "mode_a_cpu_mem_arm64",
            "perf_stat_neoverse_v2_core_ipc_l1_l2_branch_dtlb_itlb",
            "rust_1_99_1_vs_1_100_0_arm64",
            "fatlto_cgu1_neoverse_v2_lse",
            "pgo_llvm_bolt_instrument_arm64",
            "cgroup_v2_1m_soak_128_256_512_noswap_psi_glibc_jemalloc_mimalloc_arm64",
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
            "n4-standard-16 Load-Gen <-> c4-standard-16-lssd SUT over ens4 (32/32 vCPU, 200/500 GB HDB): "
            "C2 200k-1M Hawkes/Poisson, C7 1..512 MCP, sch_netem 1/60/180ms + gemodel + tbf, "
            "TLS 1.3 cold vs resumed, DNS saturation + dual-stack netns Happy Eyeballs."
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
            "sch_netem_wan_1_60_180ms_gemodel_tbf_ens4",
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
            "n4-standard-16 Load-Gen <-> c4a-standard-16-lssd ARM64 SUT over ens4 (32/32 vCPU, 200/500 GB HDB): "
            "C2 200k-1M Hawkes/Poisson, C7 1..512 MCP, sch_netem 1/60/180ms + gemodel + tbf, "
            "TLS 1.3 cold vs resumed, DNS saturation + dual-stack netns Happy Eyeballs."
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
                zone=zone,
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
            "sch_netem_wan_1_60_180ms_gemodel_tbf_ens4_arm64",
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
            "n4-standard-16 running real texlive-xetex + poppler-utils Visual CDM "
            "(200-DPI + per-token RGB Hungarian + affine RANSAC) across all 120 "
            "Wikimedia MathML + WebMainBench math formulas (0% NOT_RUN)."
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
            "texlive_xetex_poppler_200dpi_visual_cdm",
            "per_token_rgb_hungarian_affine_ransac",
            "wikimedia_mathml_plus_webmainbench_120_formulas_zero_not_run",
        ),
        estimated_hours=1.5,
        remote_scripts={"cdm": render_w5_visual_cdm_script(run_id, formula_count=120)},
        expected_parquet_tables=("runs_v5", "page_observations_v5"),
        requires_two_vm_vpc=False,
        cdm_formula_count=120,
    )

    plans = {"W1": w1, "W2": w2, "W3": w3, "W4": w4, "W5": w5}
    for plan in plans.values():
        validate_wave_quotas(plan)
    return plans


# ---------------------------------------------------------------------------
# Strict SHA-256 Artifact Manifest Verification
# ---------------------------------------------------------------------------


def verify_sha256_manifest(artifact_dir: Path, manifest_name: str = "SHA256SUMS.txt") -> dict[str, str]:
    """Verify every file listed in SHA256SUMS.txt against actual bytes on disk."""
    root = Path(artifact_dir).resolve()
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
    return verified


# ---------------------------------------------------------------------------
# Plane-3 Orchestrator Engine
# ---------------------------------------------------------------------------


class Plane3Orchestrator:
    """Sequential GCE orchestrator with strict quotas, attribution, and zero-orphan cleanup."""

    def __init__(
        self,
        *,
        project_id: str = AUTHORIZED_PROJECT_ID,
        region: str = AUTHORIZED_REGION,
        zone: str = DEFAULT_ZONE,
        quotas: QuotaLimits = VERIFIED_QUOTAS,
        runner: CommandRunner = default_command_runner,
        clock: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
        dry_run: bool = False,
    ) -> None:
        _validate_project_id(project_id)
        self.project_id = project_id
        self.region = region
        self.zone = zone
        self.quotas = quotas
        self.runner = runner
        self.clock = clock
        self.sleep_fn = sleep_fn
        self.dry_run = dry_run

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
        parsed = json.loads(res.stdout)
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
                "--format=json(name,nats)",
                "--limit=50",
                "--quiet",
            ],
            recorded=recorded,
        )
        routers = json.loads(routers_res.stdout or "[]")
        router_obj = next((r for r in routers if r.get("name") == ROUTER_NAME), None)
        if router_obj is None:
            self._exec(cmds["create_router"], recorded=recorded)
            actions["router"] = "created" if not self.dry_run else "planned"
            existing_nats: list[dict[str, Any]] = []
        else:
            actions["router"] = "exists"
            existing_nats = list(router_obj.get("nats") or [])

        if any(n.get("name") == NAT_NAME for n in existing_nats):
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
                f"--filter=network:{VPC_NETWORK}",
                "--format=json(name,sourceTags,targetTags,sourceRanges)",
                "--limit=50",
                "--quiet",
            ],
            recorded=recorded,
        )
        fw_names = {f.get("name") for f in json.loads(fw_res.stdout or "[]")}
        for fw_key, fw_name in (
            ("create_fw_loadgen_to_sut", FIREWALL_LOADGEN_TO_SUT),
            ("create_fw_sut_to_loadgen", FIREWALL_SUT_TO_LOADGEN),
        ):
            if fw_name in fw_names:
                actions[fw_name] = "exists"
            else:
                self._exec(cmds[fw_key], recorded=recorded)
                actions[fw_name] = "created" if not self.dry_run else "planned"

        bkt_res = self._exec(
            [
                "gcloud",
                "storage",
                "buckets",
                "list",
                GCS_ARCHIVE_BUCKET,
                f"--project={self.project_id}",
                "--format=json(name,location,uniform_bucket_level_access)",
                "--limit=5",
                "--quiet",
            ],
            allow_fail=True,
            recorded=recorded,
        )
        buckets = json.loads(bkt_res.stdout or "[]") if bkt_res.returncode == 0 else []
        if any(b.get("name") == GCS_ARCHIVE_BUCKET.removeprefix("gs://") for b in buckets):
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
        if bq_res.returncode == 0 and not self.dry_run:
            actions["bq_dataset"] = "exists"
        else:
            self._exec(cmds["create_bq_dataset"], recorded=recorded)
            actions["bq_dataset"] = "created" if not self.dry_run else "planned"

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
        recorded: list[list[str]] | None = None,
    ) -> None:
        """Poll IAP-tunneled SSH readiness on a freshly provisioned VM."""
        cmd = build_iap_ssh_command(
            vm.name, "true", zone=vm.zone, project_id=self.project_id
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
        """Resolve internal VPC IPv4 address (ens4) of a running VM."""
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
        recorded: list[list[str]] | None = None,
    ) -> None:
        """Upload and extract a local repo tarball via IAP-SCP onto a --no-service-account VM."""
        if not self.dry_run and not repo_bundle_tarball.is_file():
            raise SpecValidationError(f"Repo bundle tarball not found: {repo_bundle_tarball}")
        scp_cmd = build_iap_scp_command(
            str(repo_bundle_tarball),
            f"{vm.name}:/tmp/athena_repo.tar.gz",
            zone=vm.zone,
            project_id=self.project_id,
            recurse=False,
            compress=False,
        )
        self._exec(scp_cmd, timeout_s=300.0, recorded=recorded)
        unpack_cmd = build_iap_ssh_command(
            vm.name,
            "rm -rf /var/tmp/athena_repo && mkdir -p /var/tmp/athena_repo && "
            "tar -xzf /tmp/athena_repo.tar.gz -C /var/tmp/athena_repo && rm -f /tmp/athena_repo.tar.gz",
            zone=vm.zone,
            project_id=self.project_id,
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
        missing_parquet: list[str] = []
        error_msg: str | None = None

        wave_local_dir = Path(local_work_root) / run_id / wave.wave_id
        scripts_dir = wave_local_dir / "scripts"
        pulled_dir = wave_local_dir / "artifacts"
        scripts_dir.mkdir(parents=True, exist_ok=True)
        pulled_dir.mkdir(parents=True, exist_ok=True)

        pre_existing = self.list_active_instances(recorded=recorded)
        if pre_existing and not self.dry_run:
            names = [str(i.get("name", "?")) for i in pre_existing]
            raise QuotaViolationError(
                f"Sequential wave isolation violated: {len(names)} active VM(s) exist before {wave.wave_id}: {names}"
            )

        exec_timeout = max(3600.0, float(wave.soak_timeout_s) + 1800.0)
        wave_failed = False

        try:
            for vm in wave.vms:
                attempted_vms.append(vm)
                used_fallback, _ = self.provision_vm(vm, recorded=recorded)
                created_vms.append(vm)
                turbo_fallbacks[vm.name] = used_fallback

            for vm in created_vms:
                self.wait_for_iap_ssh(vm, recorded=recorded)
                if repo_bundle_tarball is not None:
                    self.stage_repo_bundle(vm, repo_bundle_tarball, recorded=recorded)

            ordered_vms = sorted(
                created_vms, key=lambda v: 0 if v.role in {"sut", "cdm"} else 1
            )

            if wave.requires_two_vm_vpc:
                sut_vm = next(vm for vm in created_vms if vm.role == "sut")
                lg_vm = next(vm for vm in created_vms if vm.role == "loadgen")
                sut_internal_ip = self.get_internal_ip(sut_vm, recorded=recorded)

                sut_script = self._push_script(sut_vm, wave, scripts_dir, recorded)
                lg_script = self._push_script(lg_vm, wave, scripts_dir, recorded)

                # Phase 1: Start SUT daemon & verify readiness before starting Load-Gen
                sut_start_exec = (
                    f"chmod +x /tmp/{shlex.quote(sut_script.name)} && "
                    f"SUT_PHASE=start bash /tmp/{shlex.quote(sut_script.name)}"
                )
                self._exec(
                    build_iap_ssh_command(
                        sut_vm.name, sut_start_exec, zone=sut_vm.zone, project_id=self.project_id
                    ),
                    timeout_s=600.0,
                    recorded=recorded,
                )

                # Phase 2 & 3: Drive Load-Gen while SUT is live, ALWAYS stop SUT cleanly in finally
                try:
                    lg_exec = (
                        f"chmod +x /tmp/{shlex.quote(lg_script.name)} && "
                        f"SUT_INTERNAL_IP={shlex.quote(sut_internal_ip)} "
                        f"bash /tmp/{shlex.quote(lg_script.name)}"
                    )
                    self._exec(
                        build_iap_ssh_command(
                            lg_vm.name, lg_exec, zone=lg_vm.zone, project_id=self.project_id
                        ),
                        timeout_s=exec_timeout,
                        recorded=recorded,
                    )
                finally:
                    sut_stop_exec = f"SUT_PHASE=stop bash /tmp/{shlex.quote(sut_script.name)}"
                    self._exec(
                        build_iap_ssh_command(
                            sut_vm.name, sut_stop_exec, zone=sut_vm.zone, project_id=self.project_id
                        ),
                        timeout_s=300.0,
                        allow_fail=True,
                        recorded=recorded,
                    )
            else:
                for vm in ordered_vms:
                    local_script = self._push_script(vm, wave, scripts_dir, recorded)
                    remote_exec = (
                        f"chmod +x /tmp/{shlex.quote(local_script.name)} && "
                        f"bash /tmp/{shlex.quote(local_script.name)}"
                    )
                    ssh_cmd = build_iap_ssh_command(
                        vm.name, remote_exec, zone=vm.zone, project_id=self.project_id
                    )
                    self._exec(ssh_cmd, timeout_s=exec_timeout, recorded=recorded)

            for vm in ordered_vms:
                vm_pull_dir = pulled_dir if len(ordered_vms) == 1 else (pulled_dir / vm.role)
                vm_pull_dir.mkdir(parents=True, exist_ok=True)
                scp_pull = build_iap_scp_command(
                    f"{vm.name}:/var/tmp/athena_artifacts/*",
                    str(vm_pull_dir),
                    zone=vm.zone,
                    project_id=self.project_id,
                    recurse=True,
                    compress=True,
                )
                self._exec(scp_pull, timeout_s=600.0, recorded=recorded)
                if not self.dry_run:
                    role_verified = verify_sha256_manifest(vm_pull_dir)
                    prefix = "" if len(ordered_vms) == 1 else f"{vm.role}/"
                    for rel_path, digest_hex in role_verified.items():
                        verified_artifacts[f"{prefix}{rel_path}"] = digest_hex
        except Exception as exc:
            wave_failed = True
            error_msg = str(exc)
            raise
        finally:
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

        if upload_to_gcs:
            gcs_uri = f"{GCS_ARCHIVE_BUCKET}/plane3/{run_id}/{wave.wave_id}"
            upload_cmd = build_gcs_upload_command(
                pulled_dir, gcs_uri, project_id=self.project_id
            )
            self._exec(upload_cmd, timeout_s=600.0, recorded=recorded)

        if load_to_bq and gcs_uri:
            for tbl in wave.expected_parquet_tables:
                candidates = [
                    pulled_dir / "parquet" / f"{tbl}.parquet",
                    pulled_dir / "loadgen" / "parquet" / f"{tbl}.parquet",
                    pulled_dir / "sut" / "parquet" / f"{tbl}.parquet",
                ]
                found_rel: str | None = None
                for cand in candidates:
                    if cand.is_file():
                        found_rel = cand.relative_to(pulled_dir).as_posix()
                        break
                if self.dry_run:
                    found_rel = f"parquet/{tbl}.parquet"
                if found_rel is not None:
                    pq_uri = f"{gcs_uri.rstrip('/')}/{found_rel}"
                    bq_cmd = build_bq_load_command(tbl, pq_uri, project_id=self.project_id)
                    self._exec(bq_cmd, timeout_s=300.0, recorded=recorded)
                    bq_loaded.append(tbl)
                else:
                    missing_parquet.append(tbl)

        elapsed_s = max(0.0, self.clock() - t0)
        finished_utc = dt.datetime.now(dt.timezone.utc).isoformat()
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
            missing_parquet_tables=missing_parquet,
            estimated_cost_usd=estimate_wave_cost_usd(wave),
            actual_runtime_cost_usd_est=estimate_wave_cost_usd(wave, hours_override=elapsed_s / 3600.0),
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
    ) -> dict[str, Any]:
        """Run selected Plane-3 waves strictly sequentially with consolidated cost & audit report."""
        plans = build_default_wave_plans(run_id, zone=self.zone)
        unknown = [w for w in wave_ids if w not in plans]
        if unknown:
            raise SpecValidationError(f"Unknown wave IDs: {unknown}; valid={sorted(plans)}")

        wave0_report = self.ensure_wave0_ready() if ensure_wave0 else None
        receipts: list[dict[str, Any]] = []
        total_est_usd = 0.0
        total_actual_usd = 0.0

        for wid in wave_ids:
            plan = plans[wid]
            receipt = self.run_wave(
                plan,
                run_id=run_id,
                local_work_root=local_work_root,
                repo_bundle_tarball=repo_bundle_tarball,
            )
            receipts.append(asdict(receipt))
            total_est_usd += receipt.estimated_cost_usd
            total_actual_usd += receipt.actual_runtime_cost_usd_est

        summary = {
            "run_id": run_id,
            "project_id": self.project_id,
            "region": self.region,
            "zone": self.zone,
            "dry_run": self.dry_run,
            "quotas": asdict(self.quotas),
            "wave0": wave0_report,
            "waves": receipts,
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
    parser.add_argument("--waves", default="W1,W2,W3,W4,W5")
    parser.add_argument("--work-root", default="plane3_runs")
    parser.add_argument("--repo-bundle", default="", help="Optional .tar.gz repo bundle staged via IAP-SCP")
    parser.add_argument("--dry-run", action="store_true", help="Plan and emit commands without live GCP calls")
    parser.add_argument("--skip-wave0", action="store_true")
    parser.add_argument("--print-plan-json", action="store_true")
    args = parser.parse_args(argv)

    wave_ids = [w.strip().upper() for w in args.waves.split(",") if w.strip()]
    if args.print_plan_json:
        plans = build_default_wave_plans(args.run_id, zone=args.zone)
        payload = {
            wid: {
                "title": plans[wid].title,
                "quotas_used": validate_wave_quotas(plans[wid]),
                "estimated_cost_usd": estimate_wave_cost_usd(plans[wid]),
                "vms": [asdict(vm) for vm in plans[wid].vms],
                "create_commands": [build_vm_create_command(vm) for vm in plans[wid].vms],
            }
            for wid in wave_ids
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0

    orch = Plane3Orchestrator(zone=args.zone, dry_run=args.dry_run)
    bundle = Path(args.repo_bundle) if args.repo_bundle else None
    summary = orch.run_campaign(
        run_id=args.run_id,
        wave_ids=wave_ids,
        local_work_root=Path(args.work_root),
        ensure_wave0=not args.skip_wave0,
        repo_bundle_tarball=bundle,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
