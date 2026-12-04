#!/usr/bin/env python3
"""Plane-3 W5v6 Cloud Run Direct VPC Egress vs Default Egress Validation Driver.

Builds and pushes `athena-bench-rs/deploy/Dockerfile.cloudrun` to Artifact Registry
(`us-central1-docker.pkg.dev/athena-core-research-261017/athena-v6/worker:w5v6`),
deploys transiently to Cloud Run (`us-central1`) in both:
  1. Direct VPC Egress mode (`--network=athena-research --subnet=athena-research-us --vpc-egress=all-traffic`)
  2. Default egress mode (`--clear-network`)
measures cold-start latency, warm p50/p95/p99 latency, outbound egress probe delta,
and active/idle CPU+RAM Tier-1 billing metrics, then tears down BOTH Cloud Run services
and the Artifact Registry image & repository with strict zero-orphan verification.

Security & Transport Invariants:
- Routes all `gcloud` commands through `run_plane3_wave_win.run_cli` when present on
  Windows, always enforcing `CLOUDSDK_METRICS_ENVIRONMENT="antigravity datacloud.antigravity"`.
- Deploys with `--no-allow-unauthenticated`; acquires identity tokens strictly in memory
  and never prints, logs, or serializes bearer tokens.
- Uses `try ... finally` guaranteed cleanup verifying `gcloud run services list == []`
  and Artifact Registry repository `athena-v6` absent (`0` orphans).
"""
from __future__ import annotations

import argparse
from dataclasses import asdict
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Mapping, Sequence

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cloud_experiments.plane3_gcp_orchestrator import (  # noqa: E402
    AUTHORIZED_PROJECT_ID,
    AUTHORIZED_REGION,
    CLOUDRUN_ARTIFACT_REPO,
    CLOUDRUN_DOCKERFILE_REL,
    CLOUDRUN_IMAGE_URI,
    CommandExecutionError,
    CommandResult,
    DAK_GCLOUD_METRICS_TAG,
    SUBNET_NAME,
    VPC_NETWORK,
    build_artifact_registry_create_command,
    build_artifact_registry_delete_image_command,
    build_artifact_registry_delete_repo_command,
    build_cloudrun_delete_command,
    build_cloudrun_deploy_command,
    build_cloudrun_list_command,
    build_w5v6_cloudrun_plan,
)

DEFAULT_DRIVER_DIR = Path(
    r"C:\Users\ADMIN\.gemini\antigravity\brain\01a13a89-d99a-7353-88a8-3e5eb3f8d47a\scratch\plane3_run"
)
DEFAULT_OUT_DIR = Path("plane3_runs/w5v6_cloudrun")
METRICS_ENV_TOKENS: tuple[str, str] = ("antigravity", DAK_GCLOUD_METRICS_TAG)

# Official GCP Cloud Run Tier-1 (us-central1) billing rates matching athena-economics
CLOUDRUN_TIER1_REQ_VCPU_S_USD = 0.000024
CLOUDRUN_TIER1_REQ_GIB_S_USD = 0.0000025
CLOUDRUN_TIER1_REQ_PER_1M_USD = 0.40
CLOUDRUN_TIER1_INST_VCPU_S_USD = 0.000018
CLOUDRUN_TIER1_INST_GIB_S_USD = 0.0000020
CLOUDRUN_TIER1_IDLE_VCPU_S_USD = 0.0000025
CLOUDRUN_TIER1_IDLE_GIB_S_USD = 0.0000025
CLOUD_NAT_PER_GIB_USD = 0.045

_NOT_FOUND_RE = re.compile(r"(not\s+found|404|does\s+not\s+exist|cannot\s+find)", re.IGNORECASE)
_ALREADY_EXISTS_RE = re.compile(r"(already\s+exists|409)", re.IGNORECASE)


CliRunner = Callable[[Sequence[str], float | None, bool, list[list[str]] | None], CommandResult]
HttpProbeFn = Callable[[str, Mapping[str, str], float], tuple[int, float, dict[str, Any]]]


def build_w5v6_gcloud_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return env with `CLOUDSDK_METRICS_ENVIRONMENT` containing `antigravity datacloud.antigravity`."""
    env = dict(os.environ if base_env is None else base_env)
    tokens = env.get("CLOUDSDK_METRICS_ENVIRONMENT", "").split()
    for tok in METRICS_ENV_TOKENS:
        if tok not in tokens:
            tokens.append(tok)
    env["CLOUDSDK_METRICS_ENVIRONMENT"] = " ".join(tokens)
    return env


def load_cli_runner_and_ssl(
    driver_dir: Path | None = None,
) -> tuple[CliRunner, ssl.SSLContext, str]:
    """Load `run_plane3_wave_win.run_cli` when available, else return verified POSIX runner."""
    if driver_dir is not None and (driver_dir / "run_plane3_wave_win.py").is_file():
        driver_str = str(driver_dir)
        if driver_str not in sys.path:
            sys.path.insert(0, driver_str)
        import run_plane3_wave_win as drv  # type: ignore

        def _win_runner(
            cmd: Sequence[str],
            timeout_s: float | None = 600.0,
            allow_fail: bool = False,
            recorded: list[list[str]] | None = None,
        ) -> CommandResult:
            return drv.run_cli(
                cmd,
                timeout_s=timeout_s,
                allow_fail=allow_fail,
                recorded=recorded,
            )

        return _win_runner, drv._HTTP_SSL_CTX, "run_plane3_wave_win.run_cli"

    ssl_ctx = ssl.create_default_context()

    def _posix_runner(
        cmd: Sequence[str],
        timeout_s: float | None = 600.0,
        allow_fail: bool = False,
        recorded: list[list[str]] | None = None,
    ) -> CommandResult:
        cmd_list = list(cmd)
        if recorded is not None:
            recorded.append(cmd_list)
        env = build_w5v6_gcloud_env()
        proc = subprocess.run(
            cmd_list,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
        res = CommandResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
        if res.returncode != 0 and not allow_fail:
            raise CommandExecutionError(cmd_list, res.returncode, res.stdout, res.stderr)
        return res

    return _posix_runner, ssl_ctx, "subprocess_direct"


def _parse_memory_gib(memory_spec: str) -> float:
    spec = memory_spec.strip()
    if spec.endswith("Gi"):
        return float(spec[:-2])
    if spec.endswith("Mi"):
        return float(spec[:-2]) / 1024.0
    if spec.endswith("G"):
        return float(spec[:-1])
    raise ValueError(f"Unsupported Cloud Run memory spec: {memory_spec!r}")


def _percentile(sorted_vals: Sequence[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (len(sorted_vals) - 1) * max(0.0, min(1.0, q))
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac)


def compute_cloudrun_billing_metrics(
    *,
    cpu_count: float,
    memory_gib: float,
    concurrency: int,
    cold_start_ms: float,
    warm_latencies_ms: Sequence[float],
    idle_window_s: float,
    cpu_throttling: bool,
    egress_mode: str,
    avg_payload_kib: float = 180.46,
) -> dict[str, Any]:
    """Compute active & idle CPU+RAM Cloud Run billing metrics aligned with athena-economics."""
    n_warm = len(warm_latencies_ms)
    total_reqs = 1 + n_warm
    # Cloud Run bills active container time in >= 100ms increments (minimum 100ms per request-based instance burst)
    active_wall_s = (cold_start_ms + sum(warm_latencies_ms)) / 1000.0
    billed_active_inst_s = max(0.1 * total_reqs, active_wall_s)
    active_vcpu_s = round(billed_active_inst_s * cpu_count, 6)
    active_gib_s = round(billed_active_inst_s * memory_gib, 6)

    idle_s = max(0.0, idle_window_s)
    idle_vcpu_s = round(idle_s * cpu_count, 6)
    idle_gib_s = round(idle_s * memory_gib, 6)

    if cpu_throttling:
        billing_model = "request_based"
        observed_active_usd = (
            active_vcpu_s * CLOUDRUN_TIER1_REQ_VCPU_S_USD
            + active_gib_s * CLOUDRUN_TIER1_REQ_GIB_S_USD
            + (total_reqs / 1_000_000.0) * CLOUDRUN_TIER1_REQ_PER_1M_USD
        )
        observed_idle_usd = 0.0
    else:
        billing_model = "instance_based"
        observed_active_usd = (
            active_vcpu_s * CLOUDRUN_TIER1_INST_VCPU_S_USD
            + active_gib_s * CLOUDRUN_TIER1_INST_GIB_S_USD
            + (total_reqs / 1_000_000.0) * CLOUDRUN_TIER1_REQ_PER_1M_USD
        )
        observed_idle_usd = (
            idle_vcpu_s * CLOUDRUN_TIER1_INST_VCPU_S_USD
            + idle_gib_s * CLOUDRUN_TIER1_INST_GIB_S_USD
        )

    mean_warm_s = (sum(warm_latencies_ms) / max(1, n_warm)) / 1000.0
    eff_conc = max(1, concurrency)
    inst_s_per_1m = (1_000_000.0 * mean_warm_s) / eff_conc
    proj_1m_compute_usd = (
        inst_s_per_1m * cpu_count * (CLOUDRUN_TIER1_REQ_VCPU_S_USD if cpu_throttling else CLOUDRUN_TIER1_INST_VCPU_S_USD)
        + inst_s_per_1m * memory_gib * (CLOUDRUN_TIER1_REQ_GIB_S_USD if cpu_throttling else CLOUDRUN_TIER1_INST_GIB_S_USD)
        + CLOUDRUN_TIER1_REQ_PER_1M_USD
    )
    # Direct VPC Egress carries $0 Serverless VPC Access connector fee; when vpc-egress=all-traffic
    # routes internet egress through Cloud NAT, Cloud NAT adds $0.045/GiB processed.
    egress_gib_per_1m = (1_000_000.0 * avg_payload_kib) / (1024.0 * 1024.0)
    proj_1m_nat_usd = egress_gib_per_1m * CLOUD_NAT_PER_GIB_USD if egress_mode == "direct_vpc" else 0.0

    return {
        "billing_model": billing_model,
        "cpu_count": cpu_count,
        "memory_gib": memory_gib,
        "concurrency": concurrency,
        "direct_vpc_connector_fee_usd": 0.0,
        "active_vcpu_s": active_vcpu_s,
        "active_gib_s": active_gib_s,
        "idle_vcpu_s": idle_vcpu_s,
        "idle_gib_s": idle_gib_s,
        "observed_active_usd": round(observed_active_usd, 8),
        "observed_idle_usd": round(observed_idle_usd, 8),
        "projected_1m_req_compute_usd": round(proj_1m_compute_usd, 4),
        "projected_1m_req_cloud_nat_usd": round(proj_1m_nat_usd, 4),
        "projected_1m_req_total_usd": round(proj_1m_compute_usd + proj_1m_nat_usd, 4),
    }


def build_cloudbuild_config_yaml(dockerfile_relpath: str, image_uri: str) -> str:
    """Render minimal Cloud Build YAML building `Dockerfile.cloudrun` and pushing to Artifact Registry."""
    return (
        "steps:\n"
        "  - name: 'gcr.io/cloud-builders/docker'\n"
        f"    args: ['build', '-f', '{dockerfile_relpath}', '-t', '{image_uri}', '.']\n"
        "images:\n"
        f"  - '{image_uri}'\n"
    )


def build_cloudbuild_submit_command(
    context_dir: Path,
    config_path: Path,
    *,
    region: str = AUTHORIZED_REGION,
    project_id: str = AUTHORIZED_PROJECT_ID,
) -> list[str]:
    return [
        "gcloud",
        "builds",
        "submit",
        str(context_dir),
        f"--config={config_path}",
        f"--region={region}",
        f"--project={project_id}",
        "--quiet",
    ]


def build_ar_repo_list_command(
    *,
    region: str = AUTHORIZED_REGION,
    project_id: str = AUTHORIZED_PROJECT_ID,
) -> list[str]:
    return [
        "gcloud",
        "artifacts",
        "repositories",
        "list",
        f"--location={region}",
        f"--project={project_id}",
        "--format=json",
        "--quiet",
    ]


def _default_http_probe(
    url: str,
    headers: Mapping[str, str],
    timeout_s: float,
    ssl_ctx: ssl.SSLContext,
) -> tuple[int, float, dict[str, Any]]:
    req = urllib.request.Request(url, method="GET", headers=dict(headers))
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, context=ssl_ctx, timeout=timeout_s) as resp:
        raw = resp.read()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        payload = json.loads(raw.decode("utf-8")) if raw else {}
        return int(resp.status), elapsed_ms, payload


def _write_sha256_manifest(out_dir: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    lines: list[str] = []
    for fp in sorted(out_dir.rglob("*")):
        if not fp.is_file() or fp.name == "SHA256SUMS.txt":
            continue
        rel = fp.relative_to(out_dir).as_posix()
        digest = hashlib.sha256(fp.read_bytes()).hexdigest()
        entries[rel] = digest
        lines.append(f"{digest}  {rel}")
    (out_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return entries


def run_w5v6_cloudrun_benchmark(
    *,
    run_id: str,
    repo_root: Path = REPO_ROOT,
    out_dir: Path = DEFAULT_OUT_DIR,
    driver_dir: Path | None = None,
    project_id: str = AUTHORIZED_PROJECT_ID,
    region: str = AUTHORIZED_REGION,
    artifact_repo: str = CLOUDRUN_ARTIFACT_REPO,
    image_uri: str = CLOUDRUN_IMAGE_URI,
    build_method: str = "cloudbuild",
    cpu: str = "2",
    memory: str = "1Gi",
    concurrency: int = 32,
    warm_requests: int = 30,
    idle_window_s: float = 5.0,
    cpu_throttling: bool = True,
    vpc_egress: str = "all-traffic",
    egress_probe_host: str = "storage.googleapis.com:443",
    keep_ar_repo: bool = False,
    dry_run: bool = False,
    cli_runner: CliRunner | None = None,
    http_probe: HttpProbeFn | None = None,
) -> dict[str, Any]:
    """Execute W5v6 Cloud Run benchmark end-to-end with guaranteed zero-orphan teardown."""
    plan = build_w5v6_cloudrun_plan(
        run_id,
        region=region,
        project_id=project_id,
        artifact_repo=artifact_repo,
        image_uri=image_uri,
        network=VPC_NETWORK,
        subnet=SUBNET_NAME,
        vpc_egress=vpc_egress,
    )
    dockerfile_abs = repo_root / CLOUDRUN_DOCKERFILE_REL
    if not dockerfile_abs.is_file():
        raise FileNotFoundError(f"Missing Cloud Run Dockerfile at {dockerfile_abs}")

    if cli_runner is None:
        runner, ssl_ctx, runner_backend = load_cli_runner_and_ssl(driver_dir)
    else:
        runner = cli_runner
        ssl_ctx = ssl.create_default_context()
        runner_backend = "injected_runner"

    probe_fn: HttpProbeFn = (
        http_probe
        if http_probe is not None
        else (lambda u, h, t: _default_http_probe(u, h, t, ssl_ctx))
    )

    recorded: list[list[str]] = []
    started_utc = dt.datetime.now(dt.timezone.utc).isoformat()
    out_dir.mkdir(parents=True, exist_ok=True)

    def _exec(cmd: Sequence[str], *, timeout_s: float = 600.0, allow_fail: bool = False) -> CommandResult:
        if dry_run:
            recorded.append(list(cmd))
            return CommandResult(returncode=0, stdout="", stderr="")
        return runner(cmd, timeout_s, allow_fail, recorded)

    deploy_specs = (
        ("direct_vpc", plan.direct_vpc_service_name),
        ("default", plan.default_egress_service_name),
    )
    measurements: dict[str, Any] = {}
    deployed_services: list[str] = []
    teardown_report: dict[str, Any] = {
        "services_deleted": [],
        "ar_image_deleted": False,
        "ar_repo_deleted": False,
        "services_list_ok": False,
        "services_list_error": None,
        "ar_list_ok": keep_ar_repo,
        "ar_list_error": None,
        "remaining_cloudrun_services": [],
        "remaining_ar_repos": [],
    }
    cpu_val = float(cpu)
    mem_gib = _parse_memory_gib(memory)
    error_msg: str | None = None

    try:
        # 1. Create transient Artifact Registry repository (idempotent if already present)
        create_ar_cmd = build_artifact_registry_create_command(
            artifact_repo,
            region=region,
            project_id=project_id,
            labels=plan.labels,
        )
        ar_res = _exec(create_ar_cmd, timeout_s=120.0, allow_fail=True)
        if ar_res.returncode != 0 and not _ALREADY_EXISTS_RE.search(f"{ar_res.stdout}\n{ar_res.stderr}"):
            raise CommandExecutionError(create_ar_cmd, ar_res.returncode, ar_res.stdout, ar_res.stderr)

        # 2. Build & push Dockerfile.cloudrun to Artifact Registry
        if build_method == "cloudbuild":
            with tempfile.NamedTemporaryFile(
                mode="w", suffix="_cloudbuild_w5v6.yaml", encoding="utf-8", delete=False
            ) as tmp_cb:
                tmp_cb.write(build_cloudbuild_config_yaml(CLOUDRUN_DOCKERFILE_REL, image_uri))
                cb_path = Path(tmp_cb.name)
            try:
                cb_cmd = build_cloudbuild_submit_command(
                    repo_root, cb_path, region=region, project_id=project_id
                )
                _exec(cb_cmd, timeout_s=1200.0)
            finally:
                cb_path.unlink(missing_ok=True)
        elif build_method == "docker":
            _exec(
                [
                    "gcloud",
                    "auth",
                    "configure-docker",
                    f"{region}-docker.pkg.dev",
                    f"--project={project_id}",
                    "--quiet",
                ],
                timeout_s=120.0,
            )
            _exec(
                [
                    "docker",
                    "buildx",
                    "build",
                    "--platform=linux/amd64",
                    "-f",
                    str(dockerfile_abs),
                    "-t",
                    image_uri,
                    "--push",
                    str(repo_root),
                ],
                timeout_s=1200.0,
            )
        else:
            raise ValueError(f"Unsupported build_method: {build_method!r}")

        # 3. Deploy transiently & benchmark BOTH egress modes
        for egress_mode, svc_name in deploy_specs:
            deploy_cmd = build_cloudrun_deploy_command(
                svc_name,
                image_uri,
                egress_mode=egress_mode,
                region=region,
                project_id=project_id,
                network=VPC_NETWORK,
                subnet=SUBNET_NAME,
                vpc_egress=vpc_egress,
                cpu=cpu,
                memory=memory,
                concurrency=concurrency,
                min_instances=0,
                max_instances=2,
                cpu_throttling=cpu_throttling,
            )
            deployed_services.append(svc_name)
            _exec(deploy_cmd, timeout_s=600.0)

            url_cmd = [
                "gcloud",
                "run",
                "services",
                "describe",
                svc_name,
                f"--region={region}",
                f"--project={project_id}",
                "--format=value(status.url)",
                "--quiet",
            ]
            url_res = _exec(url_cmd, timeout_s=60.0)
            service_url = (
                url_res.stdout.strip()
                if not dry_run
                else f"https://{svc_name}.dry-run.invalid"
            )
            if not service_url:
                raise RuntimeError(f"Failed to resolve Cloud Run URL for {svc_name}")

            if dry_run:
                measurements[egress_mode] = {
                    "service_name": svc_name,
                    "service_url": service_url,
                    "status": "dry_run",
                }
                continue

            # Acquire identity token strictly in memory (NEVER printed or written to disk)
            tok_res = _exec(
                [
                    "gcloud",
                    "auth",
                    "print-identity-token",
                    f"--audiences={service_url}",
                    "--quiet",
                ],
                timeout_s=60.0,
                allow_fail=True,
            )
            if tok_res.returncode != 0 or not tok_res.stdout.strip():
                tok_res = _exec(
                    ["gcloud", "auth", "print-identity-token", "--quiet"],
                    timeout_s=60.0,
                )
            id_token = tok_res.stdout.strip()
            if not id_token:
                raise RuntimeError(f"Empty Cloud Run identity token for {svc_name}")
            auth_headers = {"Authorization": f"Bearer {id_token}"}

            qs = urllib.parse.urlencode(
                {"kb": "180", "iters": "4", "egress_host": egress_probe_host}
            )
            bench_url = f"{service_url.rstrip('/')}/bench?{qs}"

            # Cold-start probe (first request immediately after fresh revision deploy)
            cs_status, cs_wall_ms, cs_body = probe_fn(bench_url, auth_headers, 60.0)
            if cs_status != 200:
                raise RuntimeError(f"Cold-start /bench failed on {svc_name}: HTTP {cs_status}")

            warm_lat_ms: list[float] = []
            egress_ms: list[float] = []
            worker_cpu_us: list[float] = []
            rss_kib_vals: list[int] = []
            errors = 0

            for _ in range(max(1, warm_requests)):
                st, wall_ms, body = probe_fn(bench_url, auth_headers, 30.0)
                if st != 200:
                    errors += 1
                    continue
                warm_lat_ms.append(wall_ms)
                if body.get("egress_probe_ms") is not None:
                    egress_ms.append(float(body["egress_probe_ms"]))
                if body.get("worker_cpu_us") is not None:
                    worker_cpu_us.append(float(body["worker_cpu_us"]))
                if body.get("rss_kib") is not None:
                    rss_kib_vals.append(int(body["rss_kib"]))

            warm_sorted = sorted(warm_lat_ms)
            egress_sorted = sorted(egress_ms)
            billing = compute_cloudrun_billing_metrics(
                cpu_count=cpu_val,
                memory_gib=mem_gib,
                concurrency=concurrency,
                cold_start_ms=cs_wall_ms,
                warm_latencies_ms=warm_lat_ms,
                idle_window_s=idle_window_s,
                cpu_throttling=cpu_throttling,
                egress_mode=egress_mode,
            )

            measurements[egress_mode] = {
                "service_name": svc_name,
                "service_url": service_url,
                "egress_mode": egress_mode,
                "cold_start_ms": round(cs_wall_ms, 3),
                "cold_start_worker_reported": bool(cs_body.get("cold_start", True)),
                "warm_requests": len(warm_lat_ms),
                "error_count": errors,
                "warm_p50_ms": round(_percentile(warm_sorted, 0.50), 3),
                "warm_p95_ms": round(_percentile(warm_sorted, 0.95), 3),
                "warm_p99_ms": round(_percentile(warm_sorted, 0.99), 3),
                "warm_mean_ms": round(sum(warm_lat_ms) / max(1, len(warm_lat_ms)), 3),
                "egress_probe_p50_ms": round(_percentile(egress_sorted, 0.50), 3),
                "egress_probe_p99_ms": round(_percentile(egress_sorted, 0.99), 3),
                "mean_worker_cpu_us": round(
                    sum(worker_cpu_us) / max(1, len(worker_cpu_us)), 3
                ),
                "peak_rss_kib": max(rss_kib_vals) if rss_kib_vals else 0,
                "billing": billing,
            }
    except Exception as exc:
        error_msg = str(exc)
        raise
    finally:
        # Guaranteed zero-orphan teardown of BOTH Cloud Run services + Artifact Registry image & repo
        for _, svc_name in deploy_specs:
            del_svc_cmd = build_cloudrun_delete_command(
                svc_name, region=region, project_id=project_id
            )
            res = _exec(del_svc_cmd, timeout_s=180.0, allow_fail=True)
            if res.returncode == 0 or _NOT_FOUND_RE.search(f"{res.stdout}\n{res.stderr}"):
                teardown_report["services_deleted"].append(svc_name)

        del_img_cmd = build_artifact_registry_delete_image_command(
            image_uri, project_id=project_id
        )
        img_res = _exec(del_img_cmd, timeout_s=180.0, allow_fail=True)
        if img_res.returncode == 0 or _NOT_FOUND_RE.search(f"{img_res.stdout}\n{img_res.stderr}"):
            teardown_report["ar_image_deleted"] = True

        if not keep_ar_repo:
            del_repo_cmd = build_artifact_registry_delete_repo_command(
                artifact_repo, region=region, project_id=project_id
            )
            repo_res = _exec(del_repo_cmd, timeout_s=180.0, allow_fail=True)
            if repo_res.returncode == 0 or _NOT_FOUND_RE.search(f"{repo_res.stdout}\n{repo_res.stderr}"):
                teardown_report["ar_repo_deleted"] = True

        # Strict fail-closed zero-orphan verification
        list_svc_res = _exec(
            build_cloudrun_list_command(region=region, project_id=project_id),
            timeout_s=120.0,
            allow_fail=True,
        )
        if not dry_run:
            if list_svc_res.returncode != 0:
                teardown_report["services_list_ok"] = False
                teardown_report["services_list_error"] = (
                    f"gcloud run services list failed (rc={list_svc_res.returncode}): "
                    f"{list_svc_res.stderr.strip()}"
                )
            else:
                try:
                    parsed_svcs = json.loads(list_svc_res.stdout)
                    if not isinstance(parsed_svcs, list):
                        raise ValueError(
                            f"expected JSON list from gcloud run services list, got {type(parsed_svcs).__name__}"
                        )
                    teardown_report["remaining_cloudrun_services"] = [
                        str(item.get("metadata", {}).get("name") or item.get("name") or "?")
                        for item in parsed_svcs
                    ]
                    teardown_report["services_list_ok"] = True
                except Exception as parse_exc:
                    teardown_report["services_list_ok"] = False
                    teardown_report["services_list_error"] = (
                        f"invalid JSON from gcloud run services list: {parse_exc}"
                    )

        list_ar_res = _exec(
            build_ar_repo_list_command(region=region, project_id=project_id),
            timeout_s=120.0,
            allow_fail=True,
        )
        if not dry_run and not keep_ar_repo:
            if list_ar_res.returncode != 0:
                teardown_report["ar_list_ok"] = False
                teardown_report["ar_list_error"] = (
                    f"gcloud artifacts repositories list failed (rc={list_ar_res.returncode}): "
                    f"{list_ar_res.stderr.strip()}"
                )
            else:
                try:
                    parsed_repos = json.loads(list_ar_res.stdout)
                    if not isinstance(parsed_repos, list):
                        raise ValueError(
                            f"expected JSON list from gcloud artifacts repositories list, got {type(parsed_repos).__name__}"
                        )
                    matching_repos = [
                        str(r.get("name", ""))
                        for r in parsed_repos
                        if str(r.get("name", "")).endswith(f"/repositories/{artifact_repo}")
                        or str(r.get("name", "")) == artifact_repo
                    ]
                    teardown_report["remaining_ar_repos"] = matching_repos
                    teardown_report["ar_list_ok"] = True
                except Exception as parse_exc:
                    teardown_report["ar_list_ok"] = False
                    teardown_report["ar_list_error"] = (
                        f"invalid JSON from gcloud artifacts repositories list: {parse_exc}"
                    )

    if not dry_run:
        if not teardown_report["services_list_ok"]:
            raise RuntimeError(
                f"Failed to verify zero orphan Cloud Run services: {teardown_report['services_list_error']}"
            )
        if teardown_report["remaining_cloudrun_services"]:
            raise RuntimeError(
                f"Orphan Cloud Run services remain after W5v6 teardown: {teardown_report['remaining_cloudrun_services']}"
            )
        if not keep_ar_repo and not teardown_report["ar_list_ok"]:
            raise RuntimeError(
                f"Failed to verify zero orphan Artifact Registry repositories: {teardown_report['ar_list_error']}"
            )
        if not keep_ar_repo and teardown_report["remaining_ar_repos"]:
            raise RuntimeError(
                f"Orphan Artifact Registry repository remains after W5v6 teardown: {teardown_report['remaining_ar_repos']}"
            )

    delta: dict[str, Any] = {}
    if (
        not dry_run
        and "direct_vpc" in measurements
        and "default" in measurements
    ):
        dv = measurements["direct_vpc"]
        df = measurements["default"]
        delta = {
            "cold_start_delta_ms": round(dv["cold_start_ms"] - df["cold_start_ms"], 3),
            "warm_p50_delta_ms": round(dv["warm_p50_ms"] - df["warm_p50_ms"], 3),
            "warm_p99_delta_ms": round(dv["warm_p99_ms"] - df["warm_p99_ms"], 3),
            "egress_p50_delta_ms": round(dv["egress_probe_p50_ms"] - df["egress_probe_p50_ms"], 3),
            "projected_1m_req_usd_delta": round(
                dv["billing"]["projected_1m_req_total_usd"]
                - df["billing"]["projected_1m_req_total_usd"],
                4,
            ),
        }

    receipt = {
        "wave_id": "W5v6",
        "suite": "athena-v6",
        "plane_id": "plane3_gcp_cloudrun",
        "epistemic_tag": "[MEASURE]" if not dry_run else "[PROPOSED]",
        "run_id": run_id,
        "project_id": project_id,
        "region": region,
        "image_uri": image_uri,
        "artifact_repo": artifact_repo,
        "network": VPC_NETWORK,
        "subnet": SUBNET_NAME,
        "vpc_egress": vpc_egress,
        "runner_backend": runner_backend,
        "dry_run": dry_run,
        "started_at_utc": started_utc,
        "finished_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "measurements": measurements,
        "direct_vpc_vs_default_delta": delta,
        "teardown": teardown_report,
        "zero_orphans_verified": (
            (not dry_run)
            and bool(teardown_report["services_list_ok"])
            and len(teardown_report["remaining_cloudrun_services"]) == 0
            and (
                keep_ar_repo
                or (
                    bool(teardown_report["ar_list_ok"])
                    and len(teardown_report["remaining_ar_repos"]) == 0
                )
            )
        ),
        "commands_recorded": recorded,
        "error": error_msg,
    }

    receipt_path = out_dir / "w5v6_cloudrun_telemetry.json"
    receipt_path.write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    _write_sha256_manifest(out_dir)
    return receipt


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Plane-3 W5v6 Cloud Run Direct VPC Egress vs Default Egress Validation Driver."
    )
    parser.add_argument("--run-id", default="v6-w5v6-cloudrun")
    parser.add_argument("--project", default=AUTHORIZED_PROJECT_ID)
    parser.add_argument("--region", default=AUTHORIZED_REGION)
    parser.add_argument("--artifact-repo", default=CLOUDRUN_ARTIFACT_REPO)
    parser.add_argument("--image-uri", default=CLOUDRUN_IMAGE_URI)
    parser.add_argument("--build-method", choices=("cloudbuild", "docker"), default="cloudbuild")
    parser.add_argument("--cpu", default="2")
    parser.add_argument("--memory", default="1Gi")
    parser.add_argument("--concurrency", type=int, default=32)
    parser.add_argument("--warm-requests", type=int, default=30)
    parser.add_argument("--idle-window-s", type=float, default=5.0)
    parser.add_argument("--no-cpu-throttling", action="store_true")
    parser.add_argument("--vpc-egress", choices=("all-traffic", "private-ranges-only"), default="all-traffic")
    parser.add_argument("--egress-probe-host", default="storage.googleapis.com:443")
    parser.add_argument("--keep-ar-repo", action="store_true")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument(
        "--driver-dir",
        type=Path,
        default=DEFAULT_DRIVER_DIR if DEFAULT_DRIVER_DIR.is_dir() else None,
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--print-plan-json", action="store_true")
    args = parser.parse_args(argv)

    if args.print_plan_json:
        plan = build_w5v6_cloudrun_plan(
            args.run_id,
            region=args.region,
            project_id=args.project,
            artifact_repo=args.artifact_repo,
            image_uri=args.image_uri,
            vpc_egress=args.vpc_egress,
        )
        payload = asdict(plan)
        payload["commands"] = {k: list(v) for k, v in plan.commands.items()}
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0

    receipt = run_w5v6_cloudrun_benchmark(
        run_id=args.run_id,
        out_dir=args.out_dir,
        driver_dir=args.driver_dir,
        project_id=args.project,
        region=args.region,
        artifact_repo=args.artifact_repo,
        image_uri=args.image_uri,
        build_method=args.build_method,
        cpu=args.cpu,
        memory=args.memory,
        concurrency=args.concurrency,
        warm_requests=args.warm_requests,
        idle_window_s=args.idle_window_s,
        cpu_throttling=not args.no_cpu_throttling,
        vpc_egress=args.vpc_egress,
        egress_probe_host=args.egress_probe_host,
        keep_ar_repo=args.keep_ar_repo,
        dry_run=args.dry_run,
    )
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
