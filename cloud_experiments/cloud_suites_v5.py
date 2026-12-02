"""Cloud-scale adversarial & conformance suites C1-C8 for Athena v2."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import http.client
import platform
import resource
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Iterator, Mapping
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cloud_experiments import lifecycle as _lifecycle  # noqa: F401
from cloud_experiments import warc_ingest
from cloud_experiments.mcp_sdk import driver as mcp_driver

V5_PROTOCOL = "athena-cloud-suites-v5/1"
LINUX_GATE_NOT_RUN = "SKIPPED_PLATFORM_UNSUPPORTED"
PINNED_DATA_ROOT = Path(
    os.environ.get("ATHENA_V5_PINNED_DIR", str(Path.home() / "athena_data" / "v5_pinned"))
)
POISON_PILLS_DIR = PINNED_DATA_ROOT / "poison_pills"
CRAWLDIAGNOSTICS_DIR = PINNED_DATA_ROOT / "crawldiagnostics"


def _cargo_env() -> dict[str, str]:
    env = os.environ.copy()
    for extra in ("/opt/homebrew/bin", str(Path.home() / ".cargo" / "bin")):
        if Path(extra).is_dir() and extra not in env.get("PATH", "").split(":"):
            env["PATH"] = f"{extra}:{env.get('PATH', '')}"
    env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "3")
    return env


def _binary_needs_rebuild(bin_path: Path, watch_paths: list[Path]) -> bool:
    if not bin_path.is_file():
        return True
    bin_mtime = bin_path.stat().st_mtime
    return any(path.is_file() and path.stat().st_mtime > bin_mtime for path in watch_paths)


def ensure_h2_torture_origin_bin() -> Path:
    manifest = REPO_ROOT / "cloud_experiments" / "h2_torture_origin" / "Cargo.toml"
    bin_path = manifest.parent / "target" / "release" / "h2_torture_origin"
    watch = [manifest, manifest.parent / "Cargo.lock", manifest.parent / "src" / "main.rs"]
    if _binary_needs_rebuild(bin_path, watch):
        subprocess.run(
            ["cargo", "build", "--release", "--locked", "--offline", "--manifest-path", str(manifest)],
            env=_cargo_env(),
            check=True,
        )
    return bin_path


def ensure_core_probe_bin() -> Path:
    bin_path = REPO_ROOT / "target" / "release" / "core_probe"
    watch = [
        REPO_ROOT / "Cargo.toml",
        REPO_ROOT / "Cargo.lock",
        REPO_ROOT / "cloud_experiments" / "core_probe.rs",
        *(REPO_ROOT / "src").rglob("*.rs"),
    ]
    if _binary_needs_rebuild(bin_path, watch):
        subprocess.run(
            [
                "cargo",
                "build",
                "--release",
                "--locked",
                "--offline",
                "--features",
                "research-probes",
                "--manifest-path",
                str(REPO_ROOT / "Cargo.toml"),
                "--bin",
                "core_probe",
            ],
            env=_cargo_env(),
            check=True,
        )
    return bin_path


def ensure_mcp_rust_bin() -> Path:
    manifest = REPO_ROOT / "cloud_experiments" / "mcp_sdk" / "rust" / "Cargo.toml"
    bin_path = manifest.parent / "target" / "release" / "athena-mcp-rust-fixture"
    watch = [manifest, manifest.parent / "Cargo.lock", manifest.parent / "src" / "main.rs"]
    if _binary_needs_rebuild(bin_path, watch):
        subprocess.run(
            ["cargo", "build", "--release", "--locked", "--offline", "--manifest-path", str(manifest)],
            env=_cargo_env(),
            check=True,
        )
    return bin_path


def ensure_service_probe_bin() -> Path:
    sp_src = REPO_ROOT / "cloud_experiments" / "service_probe.rs"
    bin_path = REPO_ROOT / "target" / "release" / "service_probe"
    ws = Path(tempfile.gettempdir()).resolve() / f"athena_v5_probe_ws_{os.getuid()}"
    ws.mkdir(parents=True, exist_ok=True)
    lock_path = ws / ".build.lock"
    with lock_path.open("w", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        ws_sp = ws / "src" / "bin" / "service_probe.rs"
        needs_build = (
            not bin_path.is_file()
            or not ws_sp.is_file()
            or ws_sp.read_bytes() != sp_src.read_bytes()
            or bin_path.stat().st_mtime < sp_src.stat().st_mtime
        )
        if needs_build:
            for rel in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml"):
                src = REPO_ROOT / rel
                if src.is_file():
                    shutil.copy2(src, ws / rel)
            if (ws / "src").exists():
                shutil.rmtree(ws / "src")
            shutil.copytree(REPO_ROOT / "src", ws / "src")
            (ws / "cloud_experiments").mkdir(parents=True, exist_ok=True)
            shutil.copy2(
                REPO_ROOT / "cloud_experiments" / "core_probe.rs",
                ws / "cloud_experiments" / "core_probe.rs",
            )
            ws_sp.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(sp_src, ws_sp)
            env = _cargo_env()
            env["CARGO_TARGET_DIR"] = str(REPO_ROOT / "target")
            subprocess.run(
                [
                    "cargo",
                    "build",
                    "--release",
                    "--locked",
                    "--offline",
                    "--manifest-path",
                    str(ws / "Cargo.toml"),
                    "--bin",
                    "service_probe",
                ],
                env=env,
                check=True,
            )
    return bin_path


def _close_proc_pipes(proc: subprocess.Popen[Any]) -> None:
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None and not stream.closed:
            try:
                stream.close()
            except OSError:
                pass


def resolve_tls_verify(verify: bool | str | Path | None = None) -> bool | str:
    """Default TLS `verify` target to `SUT_CA_PEM_PATH` when set in the environment."""
    if verify is not None:
        return str(verify) if isinstance(verify, Path) else verify
    ca_env = os.environ.get("SUT_CA_PEM_PATH", "").strip()
    return ca_env if ca_env else True


def _build_sut_ssl_context(verify: bool | str | Path | None = None) -> ssl.SSLContext:
    eff = resolve_tls_verify(verify)
    if eff is False:
        raise ValueError("Refusing to disable SUT TLS certificate verification (verify=False)")
    if isinstance(eff, str):
        ca_path = Path(eff)
        if not ca_path.is_file():
            raise FileNotFoundError(f"SUT CA PEM file not found: {ca_path}")
        return ssl.create_default_context(cafile=str(ca_path))
    return ssl.create_default_context()


def _is_loopback_host(host: str) -> bool:
    norm = host.strip().lower().strip("[]")
    return norm in ("127.0.0.1", "localhost", "::1")


def _parse_sut_origin_addr(sut_url: str) -> tuple[str, str, int]:
    parsed = urlparse(sut_url.strip())
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError(f"SUT_URL must be an https:// URL with a hostname, got {sut_url!r}")
    port = parsed.port or 443
    host = parsed.hostname
    sock_addr = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return sock_addr, host, port


def invoke_service_probe_v5(
    payload: dict[str, Any],
    *,
    timeout_s: float | None = None,
) -> dict[str, Any]:
    eff_timeout = float(
        timeout_s if timeout_s is not None else os.environ.get("ATHENA_PROBE_TIMEOUT_S", "120.0")
    )
    if eff_timeout <= 0.0:
        raise ValueError(f"timeout_s must be > 0, got {eff_timeout}")
    bin_path = ensure_service_probe_bin()
    payload = {"protocol": V5_PROTOCOL, **payload}
    with tempfile.TemporaryDirectory(prefix="athena-v5-sp-") as tmp:
        inp = Path(tmp) / "input.json"
        inp.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
        res = subprocess.run(
            [str(bin_path), str(inp)],
            capture_output=True,
            text=True,
            timeout=eff_timeout,
            check=False,
        )
    if res.returncode != 0:
        raise RuntimeError(
            f"service_probe exited with {res.returncode}: stdout={res.stdout[-800:]} stderr={res.stderr[-800:]}"
        )
    return json.loads(res.stdout)


@contextmanager
def running_h2_torture_origin(
    *,
    bind: str = "127.0.0.1:0",
    fixture_dir: Path | None = None,
) -> Iterator[dict[str, Any]]:
    bin_path = ensure_h2_torture_origin_bin()
    env = os.environ.copy()
    if fixture_dir is not None:
        env["ATHENA_ORIGIN_FIXTURE_DIR"] = str(fixture_dir)
    proc = subprocess.Popen(
        [str(bin_path), "--bind", bind, "--shutdown-on-stdin-eof"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        assert proc.stdout is not None
        banner_line = proc.stdout.readline().strip()
        if not banner_line:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"h2_torture_origin exited before banner: {err}")
        banner = json.loads(banner_line)
        yield banner
    finally:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)
        _close_proc_pipes(proc)


def _normalize_memory_max(memory_max: int | str) -> tuple[str, int]:
    if isinstance(memory_max, int):
        return str(memory_max), memory_max
    raw = memory_max.strip().upper()
    if raw.endswith("MIB"):
        mib = int(raw[:-3])
        return f"{mib}M", mib * 1024 * 1024
    if raw.endswith("M"):
        mib = int(raw[:-1])
        return f"{mib}M", mib * 1024 * 1024
    val = int(raw)
    return str(val), val


def build_linux_cgroup_v2_faf_argv(
    inner_argv: list[str],
    memory_max_bytes: int | str = 256 * 1024 * 1024,
    *,
    user_scope: bool | None = None,
) -> list[str]:
    mem_spec, _ = _normalize_memory_max(memory_max_bytes)
    use_user = (isinstance(memory_max_bytes, int)) if user_scope is None else user_scope
    cmd = ["systemd-run"]
    if use_user:
        cmd.append("--user")
    cmd.extend([
        "--scope",
        "-p",
        f"MemoryMax={mem_spec}",
        "-p",
        "MemorySwapMax=0",
        "--",
        *inner_argv,
    ])
    return cmd


def _parse_cgroup_oom_kills(events_path: Path) -> int:
    if not events_path.is_file():
        return 0
    try:
        for line in events_path.read_text(encoding="ascii").splitlines():
            parts = line.strip().split()
            if len(parts) == 2 and parts[0] == "oom_kill":
                return int(parts[1])
    except (OSError, ValueError):
        return 0
    return 0


def _run_direct_cgroupfs_v2(
    inner_argv: list[str],
    memory_max: int | str,
) -> dict[str, Any] | None:
    mem_spec, mem_bytes = _normalize_memory_max(memory_max)
    cg_root = Path("/sys/fs/cgroup")
    if not (cg_root / "cgroup.controllers").is_file() or not os.access(cg_root, os.W_OK):
        return None
    cg_dir = cg_root / f"athena_c1_faf_{os.getpid()}_{secrets.token_hex(4)}"
    try:
        cg_dir.mkdir(parents=False, exist_ok=False)
        (cg_dir / "memory.max").write_text(f"{mem_bytes}\n", encoding="ascii")
        swap_max = cg_dir / "memory.swap.max"
        if swap_max.exists():
            swap_max.write_text("0\n", encoding="ascii")
        script = f'echo $$ > "{cg_dir / "cgroup.procs"}" && exec "$@"'
        cmd = ["sh", "-ec", script, "athena-cgv2", *inner_argv]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=90.0, check=False)
        oom_kills = _parse_cgroup_oom_kills(cg_dir / "memory.events")
        if res.returncode in (-9, 137) and oom_kills == 0:
            oom_kills = 1
        faf = 0 if (res.returncode == 0 and oom_kills == 0) else 1
        return {
            "status": "PASS" if faf == 0 else "FAF_ABORT",
            "cgroups_mode": "live_cgroups_v2",
            "driver": "cgroupfs_v2_direct",
            "exit_code": res.returncode,
            "faf": faf,
            "oom_kill": oom_kills,
            "memory_max_spec": mem_spec,
            "memory_max_bytes": mem_bytes,
            "planned_argv": build_linux_cgroup_v2_faf_argv(inner_argv, memory_max, user_scope=False),
        }
    except OSError:
        return None
    finally:
        try:
            if cg_dir.exists():
                cg_dir.rmdir()
        except OSError:
            pass


def run_linux_cgroup_v2_faf_gate(
    inner_argv: list[str],
    *,
    memory_max_bytes: int | str = 256 * 1024 * 1024,
) -> dict[str, Any]:
    mem_spec, mem_bytes = _normalize_memory_max(memory_max_bytes)
    planned_argv = build_linux_cgroup_v2_faf_argv(inner_argv, memory_max_bytes, user_scope=False)
    if platform.system() != "Linux" or not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
        mode = "darwin_rlimit_baseline" if platform.system() == "Darwin" else "non_linux_baseline"
        return {
            "status": LINUX_GATE_NOT_RUN,
            "cgroups_mode": mode,
            "host_os": platform.system(),
            "reason": "Linux kernel cgroups v2 unavailable on non-Linux host",
            "memory_max_spec": mem_spec,
            "memory_max_bytes": mem_bytes,
            "faf": None,
            "oom_kill": None,
            "planned_argv": planned_argv,
        }
    if shutil.which("systemd-run") is not None:
        scope_candidates = (False, True) if os.geteuid() == 0 else (True, False)
        for use_user in scope_candidates:
            probe_cmd = build_linux_cgroup_v2_faf_argv(["true"], memory_max_bytes, user_scope=use_user)
            probe = subprocess.run(probe_cmd, capture_output=True, text=True, timeout=15.0, check=False)
            if probe.returncode == 0:
                exec_argv = build_linux_cgroup_v2_faf_argv(
                    inner_argv, memory_max_bytes, user_scope=use_user
                )
                res = subprocess.run(exec_argv, capture_output=True, text=True, timeout=90.0, check=False)
                oom_kill = (
                    1
                    if (res.returncode in (-9, 137) or "oom-kill" in res.stderr.lower())
                    else 0
                )
                faf = 0 if (res.returncode == 0 and oom_kill == 0) else 1
                return {
                    "status": "PASS" if faf == 0 else "FAF_ABORT",
                    "cgroups_mode": "live_cgroups_v2",
                    "driver": "systemd-run-user" if use_user else "systemd-run-system",
                    "exit_code": res.returncode,
                    "faf": faf,
                    "oom_kill": oom_kill,
                    "memory_max_spec": mem_spec,
                    "memory_max_bytes": mem_bytes,
                    "planned_argv": exec_argv,
                }
    direct = _run_direct_cgroupfs_v2(inner_argv, memory_max_bytes)
    if direct is not None:
        return direct
    return {
        "status": LINUX_GATE_NOT_RUN,
        "cgroups_mode": "linux_unprivileged_fallback",
        "host_os": "Linux (no systemd-run scope bus or writable cgroupfs v2)",
        "reason": "No writable cgroupfs v2 delegation or systemd-run scope bus",
        "memory_max_spec": mem_spec,
        "memory_max_bytes": mem_bytes,
        "faf": None,
        "oom_kill": None,
        "planned_argv": planned_argv,
    }


def run_suite_c1() -> dict[str, Any]:
    sp_bin = ensure_service_probe_bin()
    with tempfile.TemporaryDirectory(prefix="athena-v5-c1-") as tmp:
        c1_inp = Path(tmp) / "c1_input.json"
        with running_h2_torture_origin() as banner:
            payload = {
                "protocol": V5_PROTOCOL,
                "suite": "C1",
                "origin_addr": banner["listening_addr"],
                "ca_pem_path": banner["ca_pem_path"],
                "params": {},
            }
            c1_inp.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
            probe_out = invoke_service_probe_v5(
                {
                    "suite": "C1",
                    "origin_addr": banner["listening_addr"],
                    "ca_pem_path": banner["ca_pem_path"],
                    "params": {},
                }
            )
            sweep: dict[str, dict[str, Any]] = {}
            for cap_spec in ("128M", "256M", "512M"):
                sweep[cap_spec] = run_linux_cgroup_v2_faf_gate(
                    [str(sp_bin), str(c1_inp)],
                    memory_max_bytes=cap_spec,
                )
            probe_out["linux_cgroup_v2_faf_sweep"] = sweep
            probe_out["linux_cgroup_v2_256mib_faf_gate"] = sweep["256M"]
            probe_out["cgroups_mode"] = sweep["256M"]["cgroups_mode"]
            if platform.system() == "Darwin":
                probe_out["darwin_children_maxrss_raw"] = resource.getrusage(
                    resource.RUSAGE_CHILDREN
                ).ru_maxrss
    return probe_out


def run_suite_c2(
    *,
    arrivals_per_family: int = 100_000,
    sut_url: str | None = None,
    ca_pem_path: str | Path | None = None,
    wan_profile: str | None = None,
    timeout_s: float | None = None,
) -> dict[str, Any]:
    eff_sut_url = (sut_url if sut_url is not None else os.environ.get("SUT_URL", "")).strip() or None
    eff_wan = (wan_profile if wan_profile is not None else os.environ.get("WAN_PROFILE", "")).strip() or None
    if eff_sut_url is not None:
        verify_cfg = resolve_tls_verify(ca_pem_path)
        if not isinstance(verify_cfg, str) or not Path(verify_cfg).is_file():
            raise ValueError(
                f"Remote SUT_URL={eff_sut_url!r} requires valid SUT_CA_PEM_PATH / ca_pem_path, got {verify_cfg!r}"
            )
        origin_addr, _, _ = _parse_sut_origin_addr(eff_sut_url)
        eff_timeout = float(
            timeout_s if timeout_s is not None else os.environ.get("ATHENA_SUT_TIMEOUT_S", "600.0")
        )
        out = invoke_service_probe_v5(
            {
                "suite": "C2",
                "origin_addr": origin_addr,
                "ca_pem_path": verify_cfg,
                "params": {"arrivals_per_family": arrivals_per_family},
            },
            timeout_s=eff_timeout,
        )
        out["remote_sut"] = True
        out["sut_url"] = eff_sut_url
        out["ca_pem_path"] = verify_cfg
        out["wan_profile"] = eff_wan
        out["tls_verified"] = True
        out["timeout_s"] = eff_timeout
        return out

    eff_timeout = float(
        timeout_s if timeout_s is not None else os.environ.get("ATHENA_PROBE_TIMEOUT_S", "120.0")
    )
    with running_h2_torture_origin() as banner:
        out = invoke_service_probe_v5(
            {
                "suite": "C2",
                "origin_addr": banner["listening_addr"],
                "ca_pem_path": banner["ca_pem_path"],
                "params": {"arrivals_per_family": arrivals_per_family},
            },
            timeout_s=eff_timeout,
        )
    if eff_wan is not None:
        out["wan_profile"] = eff_wan
    return out


def run_suite_c3() -> dict[str, Any]:
    with running_h2_torture_origin() as banner:
        return invoke_service_probe_v5(
            {
                "suite": "C3",
                "origin_addr": banner["listening_addr"],
                "ca_pem_path": banner["ca_pem_path"],
                "params": {},
            }
        )


def prepare_c4_fixtures(fixture_dir: Path) -> Path:
    paragraphs = [
        f"<p>Streaming segment {i}: {hashlib.sha256(f'c4-fixture-{i}'.encode('ascii')).hexdigest()}</p>"
        for i in range(256)
    ]
    doc = (
        "<html><body><main><article>" + "\n".join(paragraphs) + "</article></main></body></html>"
    ).encode("utf-8")
    gz_path = fixture_dir / "c4_stream_unit.gz"
    gz_path.write_bytes(gzip.compress(doc, compresslevel=6))
    return gz_path


def _run_c4_inner_worker() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="athena-c4-fix-") as tmp:
        fix_dir = Path(tmp)
        prepare_c4_fixtures(fix_dir)
        with running_h2_torture_origin(fixture_dir=fix_dir) as banner:
            return invoke_service_probe_v5(
                {
                    "suite": "C4",
                    "origin_addr": banner["listening_addr"],
                    "ca_pem_path": banner["ca_pem_path"],
                    "params": {"stream_fixture_name": "c4_stream_unit.gz"},
                }
            )


def run_suite_c4() -> dict[str, Any]:
    probe_out = _run_c4_inner_worker()
    c4_worker_cmd = [sys.executable, "-B", str(Path(__file__).resolve()), "--internal-c4-worker"]
    cgroup_gate = run_linux_cgroup_v2_faf_gate(c4_worker_cmd, memory_max_bytes="256M")
    netem_gate = run_linux_netns_netem_gate(c4_worker_cmd)
    probe_out["linux_cgroup_v2_256mib_faf_gate"] = cgroup_gate
    probe_out["cgroups_mode"] = cgroup_gate["cgroups_mode"]
    probe_out["linux_netns_netem_gate"] = netem_gate
    probe_out["netem_mode"] = netem_gate["netem_mode"]
    if platform.system() == "Darwin":
        probe_out["darwin_children_maxrss_raw"] = resource.getrusage(
            resource.RUSAGE_CHILDREN
        ).ru_maxrss
    return probe_out


def build_linux_netns_netem_argv(
    inner_argv: list[str],
    *,
    delay_ms: int = 40,
    jitter_ms: int = 10,
    loss_pct: float = 1.0,
) -> list[str]:
    script = (
        f"ip link set lo up && "
        f"tc qdisc add dev lo root netem delay {delay_ms}ms {jitter_ms}ms loss {loss_pct:g}% && "
        f'exec "$@"'
    )
    return ["unshare", "-rn", "sh", "-ec", script, "athena-netem", *inner_argv]


def run_linux_netns_netem_gate(inner_argv: list[str]) -> dict[str, Any]:
    planned_argv = build_linux_netns_netem_argv(inner_argv)
    if platform.system() != "Linux":
        netem_mode = (
            "darwin_loopback_baseline"
            if platform.system() == "Darwin"
            else "non_linux_loopback_baseline"
        )
        return {
            "status": LINUX_GATE_NOT_RUN,
            "netem_mode": netem_mode,
            "host_os": platform.system(),
            "reason": "Linux kernel network namespaces + tc netem unavailable on non-Linux host",
            "planned_argv": planned_argv,
        }
    if shutil.which("unshare") is None or shutil.which("tc") is None or shutil.which("ip") is None:
        return {
            "status": LINUX_GATE_NOT_RUN,
            "netem_mode": "linux_unprivileged_loopback_fallback",
            "host_os": "Linux (missing unshare/tc/ip)",
            "reason": "Missing unshare, tc, or ip binary on Linux host",
            "planned_argv": planned_argv,
        }
    probe = subprocess.run(
        build_linux_netns_netem_argv(["true"]),
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    if probe.returncode != 0:
        return {
            "status": LINUX_GATE_NOT_RUN,
            "netem_mode": "linux_unprivileged_loopback_fallback",
            "host_os": f"Linux ({probe.stderr.strip()[:120]})",
            "reason": "Unprivileged netns/tc netem probe failed",
            "planned_argv": planned_argv,
        }
    res = subprocess.run(planned_argv, capture_output=True, text=True, timeout=90.0, check=False)
    worker_summary: dict[str, Any] | None = None
    out_txt = res.stdout.strip()
    if out_txt:
        try:
            parsed = json.loads(out_txt.splitlines()[-1])
            if isinstance(parsed, dict):
                worker_summary = {
                    "h2_frame_torture_metrics": parsed.get("h2_frame_torture_metrics"),
                    "bounded_zip_bomb": parsed.get("bounded_zip_bomb"),
                    "streaming_zip_bomb": parsed.get("streaming_zip_bomb"),
                    "tarpit_recovery": parsed.get("tarpit_recovery"),
                }
        except ValueError:
            worker_summary = None
    return {
        "status": "PASS" if res.returncode == 0 else "FAIL",
        "netem_mode": "live_linux_netns",
        "exit_code": res.returncode,
        "planned_argv": planned_argv,
        "worker_summary": worker_summary,
    }


def _run_c5_inner_worker() -> dict[str, Any]:
    with running_h2_torture_origin() as banner:
        return invoke_service_probe_v5(
            {
                "suite": "C5",
                "origin_addr": banner["listening_addr"],
                "ca_pem_path": banner["ca_pem_path"],
                "params": {},
            }
        )


def run_suite_c5() -> dict[str, Any]:
    probe_out = _run_c5_inner_worker()
    gate = run_linux_netns_netem_gate(
        [sys.executable, "-B", str(Path(__file__).resolve()), "--internal-c5-netns-worker"]
    )
    probe_out["linux_netns_netem_gate"] = gate
    probe_out["netem_mode"] = gate["netem_mode"]
    return probe_out


def _c6_control_records() -> list[dict[str, Any]]:
    vendors = [
        ("cloudflare", [("cf-mitigated", "challenge")], "<html><head><title>Just a moment...</title></head><body>cf-turnstile challenge-platform</body></html>"),
        ("datadome", [("x-datadome", "protected")], "<html><body><script src='https://geo.captcha-delivery.com/captcha/'></script></body></html>"),
        ("perimeterx", [], "<html><body><div id='px-captcha'>Press and hold to confirm human</div></body></html>"),
        ("akamai", [], "<html><body><script src='/_bm/bd.js'></script><p>Access Denied sec-cpt</p></body></html>"),
        ("imperva", [], "<html><body><iframe src='/_Incapsula_Resource?SWJIYLWA=1'></iframe></body></html>"),
        ("kasada", [("x-kpsdk-ct", "01ab")], "<html><body><script>window.KPSDK={};</script></body></html>"),
        ("aws_waf", [("x-amzn-waf-action", "challenge")], "<html><body><aws-waf-captcha></aws-waf-captcha></body></html>"),
        ("ddos_guard", [], "<html><head><title>DDoS-Guard</title></head><body>ddos-guard check</body></html>"),
    ]
    rows: list[dict[str, Any]] = []
    for vendor, hdrs, html in vendors:
        rows.append({
            "category": "waf_interstitial",
            "vendor": vendor,
            "status": 200,
            "headers": hdrs,
            "body_utf8": html,
            "projected_chunks": 0,
            "expected_block": True,
        })
    prose = "<p>" + ("Empirical encyclopedia paragraph with substantive lexical tokens. " * 45) + "</p>"
    for idx in range(8):
        body_div = (
            "<html><head><script src='https://www.google.com/recaptcha/api.js'></script>"
            "<meta name='widget' content='g-recaptcha'></head><body><div id='mw-content-text'>"
            + (prose * 8)
            + f"<span>doc-{idx}</span></div></body></html>"
        )
        rows.append({
            "category": "benign_head_recaptcha",
            "vendor": None,
            "status": 200,
            "headers": [("content-type", "text/html; charset=utf-8")],
            "body_utf8": body_div,
            "projected_chunks": 6,
            "expected_block": False,
        })
        head_pad = "<meta name='citation' content='" + ("x" * 17_200) + "'>"
        body_late_main = (
            "<html><head><div class='g-recaptcha'></div>"
            + head_pad
            + "</head><body><main><article>"
            + (prose * 4)
            + f"<span>late-main-{idx}</span></article></main></body></html>"
        )
        rows.append({
            "category": "benign_head_recaptcha",
            "vendor": None,
            "status": 200,
            "headers": [("content-type", "text/html; charset=utf-8")],
            "body_utf8": body_late_main,
            "projected_chunks": 6,
            "expected_block": False,
        })
    for idx in range(8):
        clean_html = f"<html><body><main><article><h1>Article {idx}</h1>{prose * 6}</article></main></body></html>"
        rows.append({
            "category": "benign_clean",
            "vendor": None,
            "status": 200,
            "headers": [("content-type", "text/html; charset=utf-8")],
            "body_utf8": clean_html,
            "projected_chunks": 5,
            "expected_block": False,
        })
    return rows


def build_c6_corpus_jsonl(out_jsonl: Path, crawldiag_dir: Path = CRAWLDIAGNOSTICS_DIR) -> dict[str, int]:
    warc_files = sorted(crawldiag_dir.glob("*.warc.gz"))
    if not warc_files:
        raise FileNotFoundError(f"no .warc.gz files found in {crawldiag_dir}")
    warc_count = 0
    with out_jsonl.open("w", encoding="utf-8") as handle:
        for wf in warc_files:
            with wf.open("rb") as stream:
                for member in warc_ingest.iter_gzip_members(stream, max_member_bytes=4 * 1024 * 1024):
                    rec = warc_ingest.parse_warc_record(member)
                    if rec.type != "response":
                        continue
                    http = warc_ingest.parse_http_response(rec.block)
                    status = int(http.status) if http.status is not None else 502
                    body_txt = http.payload[:32_768].decode("utf-8", errors="replace")
                    hdr_pairs = list(http.headers.items())[:24]
                    expected_block = status in (403, 407, 429, 451, 503)
                    row = {
                        "category": "warc_non200",
                        "vendor": None,
                        "status": status,
                        "headers": hdr_pairs,
                        "body_utf8": body_txt,
                        "projected_chunks": 0,
                        "expected_block": expected_block,
                    }
                    handle.write(json.dumps(row, separators=(",", ":")) + "\n")
                    warc_count += 1
        controls = _c6_control_records()
        for row in controls:
            handle.write(json.dumps(row, separators=(",", ":")) + "\n")
    return {"warc_response_records": warc_count, "control_records": len(controls)}


def run_suite_c6(
    *,
    crawldiag_dir: Path = CRAWLDIAGNOSTICS_DIR,
    bandit_steps: int = 1_000_000,
    num_origins: int = 500,
    seed: int | None = None,
) -> dict[str, Any]:
    params: dict[str, Any] = {
        "bandit_steps": bandit_steps,
        "num_origins": num_origins,
    }
    if seed is not None:
        params["seed"] = seed
    with tempfile.TemporaryDirectory(prefix="athena-c6-corpus-") as tmp:
        jsonl_path = Path(tmp) / "c6_corpus.jsonl"
        manifest = build_c6_corpus_jsonl(jsonl_path, crawldiag_dir=crawldiag_dir)
        params["corpus_jsonl_path"] = str(jsonl_path)
        with running_h2_torture_origin() as banner:
            out = invoke_service_probe_v5(
                {
                    "suite": "C6",
                    "origin_addr": banner["listening_addr"],
                    "ca_pem_path": banner["ca_pem_path"],
                    "params": params,
                },
                timeout_s=240.0,
            )
    out["warc_intake_manifest"] = manifest
    return out


@contextmanager
def running_c7_engine_daemon(
    origin_addr: str,
    ca_pem_path: str,
    *,
    auth_token: str | None = None,
) -> Iterator[str]:
    sp_bin = ensure_service_probe_bin()
    token = (auth_token or "").strip() or secrets.token_hex(32)
    daemon_env = _cargo_env()
    daemon_env["ATHENA_L03_AUTH_TOKEN"] = token
    proc = subprocess.Popen(
        [str(sp_bin), "--v5-c7-engine-daemon", "0", origin_addr, ca_pem_path],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=daemon_env,
    )
    try:
        assert proc.stdout is not None
        banner_line = proc.stdout.readline().strip()
        if not banner_line:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"c7 engine daemon exited before banner: {err}")
        banner = json.loads(banner_line)
        yield str(banner["listening_addr"])
    finally:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)
        _close_proc_pipes(proc)


def _fetch_gateway_diagnostics(port: int, token: str) -> dict[str, Any]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        conn.request(
            "GET",
            "/mcp/diagnostics",
            headers={
                "Authorization": f"Bearer {token}",
                "Host": f"127.0.0.1:{port}",
            },
        )
        resp = conn.getresponse()
        raw = resp.read(65_536)
        if resp.status != 200:
            raise RuntimeError(f"diagnostics HTTP {resp.status}: {raw!r}")
        return json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


def _run_persistent_gateway_benchmark(
    rust_bin: Path,
    core_probe: Path,
    concurrency_levels: tuple[int, ...],
) -> dict[str, Any]:
    tool_name = mcp_driver.CONTRACT["tool_name"]
    token = secrets.token_hex(32)
    gw_port = mcp_driver._reserve_port()
    with running_h2_torture_origin() as banner:
        with running_c7_engine_daemon(
            banner["listening_addr"], banner["ca_pem_path"], auth_token=token
        ) as daemon_addr:
            env = {
                key: os.environ[key]
                for key in ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP")
                if key in os.environ
            }
            env.update({
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "RUST_LOG": "off",
                "ATHENA_L03_AUTH_TOKEN": token,
                "ATHENA_CORE_PROBE_BIN": str(core_probe),
                "ATHENA_PERSISTENT_ENGINE_ADDR": daemon_addr,
                "ATHENA_MCP_PERSISTENT_MAX_CONCURRENCY": "512",
            })
            gw_proc = subprocess.Popen(
                [str(rust_bin), "http-persistent", str(gw_port)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                env=env,
                bufsize=0,
            )
            stderr_buf = bytearray()

            def _drain_gw_stderr() -> None:
                assert gw_proc.stderr is not None
                while True:
                    chunk = gw_proc.stderr.read(4096)
                    if not chunk:
                        return
                    if len(stderr_buf) < 65_536:
                        stderr_buf.extend(chunk[: 65_536 - len(stderr_buf)])

            stderr_thread = threading.Thread(target=_drain_gw_stderr, daemon=True)
            stderr_thread.start()
            try:
                mcp_driver._wait_for_http(gw_proc, gw_port, stderr_buf, stderr_thread)

                def _one_persistent_call(
                    req_id: str,
                    tenant_id: str,
                    barrier: threading.Barrier | None = None,
                ) -> tuple[int, bool, bool, float]:
                    msg = mcp_driver._request(
                        "tools/call",
                        req_id,
                        {
                            "name": tool_name,
                            "arguments": {
                                "fixture_case": "short",
                                "tenant_id": tenant_id,
                            },
                        },
                    )
                    if barrier is not None:
                        barrier.wait(timeout=15.0)
                    status, decoded, _, elapsed_ns = mcp_driver._http_exchange(gw_port, msg, token)
                    is_sat = False
                    is_ok = False
                    if status == 200 and isinstance(decoded, dict):
                        res_obj = decoded.get("result", {})
                        is_err = bool(res_obj.get("isError"))
                        content = res_obj.get("content", [])
                        content_txt = (
                            str(content[0].get("text", ""))
                            if (isinstance(content, list) and content and isinstance(content[0], dict))
                            else ""
                        )
                        if "CORE_PROBE_ADMISSION_SATURATED" in content_txt:
                            is_sat = True
                        elif not is_err and '"type":"meta"' in content_txt:
                            is_ok = True
                    return status, is_ok, is_sat, elapsed_ns / 1_000_000.0

                disc_msg = mcp_driver._request("server/discover", "c7p-disc-1", {})
                st_unauth, _, _, _ = mcp_driver._http_exchange(
                    gw_port, disc_msg, token, auth_token="invalid-token"
                )
                st_origin_mcp, _, _, _ = mcp_driver._http_exchange(
                    gw_port, disc_msg, token, origin="https://attacker.invalid"
                )
                diag_bad_conn = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=5.0)
                try:
                    diag_bad_conn.request(
                        "GET",
                        "/mcp/diagnostics",
                        headers={
                            "Authorization": f"Bearer {token}",
                            "Host": f"127.0.0.1:{gw_port}",
                            "Origin": "https://attacker.invalid",
                        },
                    )
                    diag_bad_resp = diag_bad_conn.getresponse()
                    diag_bad_resp.read()
                    st_origin_diag = diag_bad_resp.status
                finally:
                    diag_bad_conn.close()
                st_legacy, _, _, _ = mcp_driver._http_exchange(
                    gw_port,
                    mcp_driver._legacy_initialize("c7p-leg-1"),
                    token,
                    header_version="2025-11-25",
                )
                bogus_cancel_conn = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=5.0)
                try:
                    bogus_cancel_conn.request(
                        "POST",
                        "/mcp/bogus",
                        body=b'{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"x"}}',
                        headers={
                            "Authorization": f"Bearer {token}",
                            "Content-Type": "application/json",
                            "Mcp-Method": "notifications/cancelled",
                            "MCP-Protocol-Version": mcp_driver.PROTOCOL_VERSION,
                            "Host": f"127.0.0.1:{gw_port}",
                            "Origin": f"http://127.0.0.1:{gw_port}",
                        },
                    )
                    bogus_resp = bogus_cancel_conn.getresponse()
                    bogus_resp.read()
                    st_bogus_cancel = bogus_resp.status
                finally:
                    bogus_cancel_conn.close()
                wrong_port = gw_port + 1 if gw_port < 65535 else gw_port - 1
                st_null_origin, _, _, _ = mcp_driver._http_exchange(
                    gw_port, disc_msg, token, origin="null"
                )
                st_wrong_port, _, _, _ = mcp_driver._http_exchange(
                    gw_port, disc_msg, token, origin=f"http://127.0.0.1:{wrong_port}"
                )
                st_wrong_scheme, _, _, _ = mcp_driver._http_exchange(
                    gw_port, disc_msg, token, origin=f"https://127.0.0.1:{gw_port}"
                )
                st_spoofed_host, _, _, _ = mcp_driver._http_exchange(
                    gw_port,
                    disc_msg,
                    token,
                    origin=f"http://127.0.0.1.attacker.invalid:{gw_port}",
                )
                st_path_origin, _, _, _ = mcp_driver._http_exchange(
                    gw_port, disc_msg, token, origin=f"http://127.0.0.1:{gw_port}/mcp"
                )
                lh_conn = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=5.0)
                try:
                    lh_body = json.dumps(disc_msg, separators=(",", ":")).encode("utf-8")
                    lh_conn.request(
                        "POST",
                        "/mcp",
                        body=lh_body,
                        headers={
                            "Authorization": f"Bearer {token}",
                            "Accept": "application/json, text/event-stream",
                            "Content-Type": "application/json",
                            "Mcp-Method": "server/discover",
                            "MCP-Protocol-Version": mcp_driver.PROTOCOL_VERSION,
                            "Host": f"localhost:{gw_port}",
                            "Origin": f"http://localhost:{gw_port}",
                        },
                    )
                    lh_resp = lh_conn.getresponse()
                    lh_resp.read()
                    st_localhost_ok = lh_resp.status
                finally:
                    lh_conn.close()

                rebind_diag_conn = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=5.0)
                try:
                    rebind_diag_conn.request(
                        "GET",
                        "/mcp/diagnostics",
                        headers={
                            "Authorization": f"Bearer {token}",
                            "Host": f"evil-rebind.attacker.invalid:{gw_port}",
                        },
                    )
                    rebind_diag_resp = rebind_diag_conn.getresponse()
                    rebind_diag_resp.read()
                    st_rebind_diag = rebind_diag_resp.status
                finally:
                    rebind_diag_conn.close()

                security_boundaries = {
                    "unauthorized_401": st_unauth == 401,
                    "bad_origin_mcp_403": st_origin_mcp == 403,
                    "bad_origin_diagnostics_403": st_origin_diag == 403,
                    "dns_rebind_host_diagnostics_403": st_rebind_diag == 403,
                    "null_origin_mcp_403": st_null_origin == 403,
                    "wrong_port_origin_mcp_403": st_wrong_port == 403,
                    "wrong_scheme_origin_mcp_403": st_wrong_scheme == 403,
                    "spoofed_host_origin_mcp_403": st_spoofed_host == 403,
                    "path_in_origin_mcp_403": st_path_origin == 403,
                    "localhost_loopback_origin_200": st_localhost_ok == 200,
                    "legacy_protocol_400": st_legacy == 400,
                    "bogus_cancel_path_404": st_bogus_cancel == 404,
                }

                t_warm0 = time.perf_counter()
                validated_tenants = 0
                expected_short_url = "https://origin.athena.test/g17c/doc/c7_short?links=6&paragraphs=6"
                for tidx in range(32):
                    w_msg = mcp_driver._request(
                        "tools/call",
                        f"c7p-warm-{tidx}",
                        {
                            "name": tool_name,
                            "arguments": {
                                "fixture_case": "short",
                                "tenant_id": f"tenant-{tidx:02d}",
                            },
                        },
                    )
                    w_st, w_dec, _, _ = mcp_driver._http_exchange(gw_port, w_msg, token)
                    if w_st == 200 and isinstance(w_dec, dict):
                        w_content = w_dec.get("result", {}).get("content", [])
                        w_txt = (
                            str(w_content[0].get("text", ""))
                            if (isinstance(w_content, list) and w_content and isinstance(w_content[0], dict))
                            else ""
                        )
                        if w_txt:
                            mcp_driver.validate_aae(
                                w_txt.encode("utf-8"),
                                expected_short_url,
                                max_bytes=131_072,
                            )
                            validated_tenants += 1
                cold_warmup_ms = (time.perf_counter() - t_warm0) * 1000.0

                keepalive_reused_ok = 0
                ka_conn = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=5.0)
                try:
                    for kidx in range(8):
                        ka_body = json.dumps(
                            mcp_driver._request(
                                "tools/call",
                                f"c7p-ka-{kidx}",
                                {
                                    "name": tool_name,
                                    "arguments": {
                                        "fixture_case": "short",
                                        "tenant_id": f"tenant-{kidx:02d}",
                                    },
                                },
                            ),
                            separators=(",", ":"),
                        ).encode("utf-8")
                        ka_conn.request(
                            "POST",
                            "/mcp",
                            body=ka_body,
                            headers={
                                "Authorization": f"Bearer {token}",
                                "Accept": "application/json, text/event-stream",
                                "Content-Type": "application/json",
                                "Connection": "keep-alive",
                                "Mcp-Method": "tools/call",
                                "Mcp-Name": tool_name,
                                "MCP-Protocol-Version": mcp_driver.PROTOCOL_VERSION,
                                "Host": f"127.0.0.1:{gw_port}",
                                "Origin": f"http://127.0.0.1:{gw_port}",
                                "X-Athena-Tenant": f"tenant-{kidx:02d}",
                            },
                        )
                        ka_resp = ka_conn.getresponse()
                        ka_raw = ka_resp.read(131_072)
                        if ka_resp.status == 200 and b'"type":' in ka_raw:
                            keepalive_reused_ok += 1
                finally:
                    ka_conn.close()

                sweep_rows: list[dict[str, Any]] = []
                for conc in concurrency_levels:
                    wave_t0 = [time.perf_counter()]
                    wave_barrier = threading.Barrier(
                        conc, action=lambda: wave_t0.__setitem__(0, time.perf_counter())
                    )
                    lats: list[float] = []
                    http_200 = 0
                    admitted = 0
                    saturated = 0
                    errors = 0
                    with ThreadPoolExecutor(max_workers=min(conc, 256)) as pool:
                        futs = [
                            pool.submit(
                                _one_persistent_call,
                                f"c7p-{conc}-{i}",
                                f"tenant-{i % 32:02d}",
                                wave_barrier,
                            )
                            for i in range(conc)
                        ]
                        for fut in as_completed(futs):
                            st, ok_flag, sat_flag, ms = fut.result()
                            lats.append(ms)
                            if st == 200:
                                http_200 += 1
                            if ok_flag:
                                admitted += 1
                            elif sat_flag:
                                saturated += 1
                            else:
                                errors += 1
                    wall_s = max(time.perf_counter() - wave_t0[0], 1e-6)
                    lats.sort()
                    sweep_rows.append({
                        "concurrency": conc,
                        "http_200": http_200,
                        "admitted_success": admitted,
                        "admission_saturated": saturated,
                        "errors": errors,
                        "throughput_rps": conc / wall_s,
                        "admitted_rps": admitted / wall_s,
                        "p50_ms": lats[len(lats) // 2],
                        "p95_ms": lats[min(len(lats) - 1, (len(lats) * 95) // 100)],
                        "p99_ms": lats[min(len(lats) - 1, (len(lats) * 99) // 100)],
                    })

                # Vector A: notifications/cancelled against in-flight hold_ms=2000 RPC (<50ms)
                cancel_req_id = "c7p-cancel-notif-1"
                hold_msg = mcp_driver._request(
                    "tools/call",
                    cancel_req_id,
                    {
                        "name": tool_name,
                        "arguments": {
                            "fixture_case": "short",
                            "tenant_id": "tenant-00",
                            "hold_ms": 2000,
                        },
                    },
                )
                with ThreadPoolExecutor(max_workers=1) as cpool:
                    hold_fut = cpool.submit(mcp_driver._http_exchange, gw_port, hold_msg, token)
                    deadline = time.perf_counter() + 2.0
                    while time.perf_counter() < deadline:
                        diag_mid = _fetch_gateway_diagnostics(gw_port, token)
                        if int(diag_mid.get("active_handlers", 0)) >= 1:
                            break
                        time.sleep(0.002)
                    notif_body = json.dumps({
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": {"requestId": cancel_req_id, "reason": "client_timeout"},
                    }, separators=(",", ":")).encode("utf-8")
                    t_cancel0 = time.perf_counter()
                    c_conn = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=5.0)
                    try:
                        c_conn.request(
                            "POST",
                            "/mcp",
                            body=notif_body,
                            headers={
                                "Authorization": f"Bearer {token}",
                                "Content-Type": "application/json",
                                "Mcp-Method": "notifications/cancelled",
                                "MCP-Protocol-Version": mcp_driver.PROTOCOL_VERSION,
                                "Host": f"127.0.0.1:{gw_port}",
                                "Origin": f"http://127.0.0.1:{gw_port}",
                                "X-Athena-Tenant": "tenant-00",
                            },
                        )
                        c_resp = c_conn.getresponse()
                        c_resp.read()
                        notif_status = c_resp.status
                    finally:
                        c_conn.close()
                    hold_st, hold_dec, _, _ = hold_fut.result(timeout=3.0)
                    while _fetch_gateway_diagnostics(gw_port, token).get("active_handlers", 1) != 0:
                        if time.perf_counter() - t_cancel0 > 1.0:
                            break
                        time.sleep(0.001)
                    notification_cancel_ms = (time.perf_counter() - t_cancel0) * 1000.0
                hold_cancelled_cleanly = (
                    notif_status == 202
                    and hold_st == 200
                    and isinstance(hold_dec, dict)
                    and "CORE_PROBE_CANCELLED" in json.dumps(hold_dec)
                )

                # Vector B: Abrupt client TCP RST disconnect (SO_LINGER=0) during hold_ms=2000 (<50ms)
                pre_diag = _fetch_gateway_diagnostics(gw_port, token)
                pre_cancelled = int(pre_diag.get("cancelled_rpcs", 0))
                disc_req_id = "c7p-cancel-rst-1"
                disc_payload = json.dumps(
                    mcp_driver._request(
                        "tools/call",
                        disc_req_id,
                        {
                            "name": tool_name,
                            "arguments": {
                                "fixture_case": "short",
                                "tenant_id": "tenant-01",
                                "hold_ms": 2000,
                            },
                        },
                    ),
                    separators=(",", ":"),
                ).encode("utf-8")
                raw_http = (
                    f"POST /mcp HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{gw_port}\r\n"
                    f"Origin: http://127.0.0.1:{gw_port}\r\n"
                    f"Authorization: Bearer {token}\r\n"
                    f"Accept: application/json, text/event-stream\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Mcp-Method: tools/call\r\n"
                    f"Mcp-Name: {tool_name}\r\n"
                    f"MCP-Protocol-Version: {mcp_driver.PROTOCOL_VERSION}\r\n"
                    f"X-Athena-Tenant: tenant-01\r\n"
                    f"Content-Length: {len(disc_payload)}\r\n"
                    f"\r\n"
                ).encode("ascii") + disc_payload
                sock = socket.create_connection(("127.0.0.1", gw_port), timeout=5.0)
                sock.sendall(raw_http)
                deadline_b = time.perf_counter() + 2.0
                while time.perf_counter() < deadline_b:
                    if int(_fetch_gateway_diagnostics(gw_port, token).get("active_handlers", 0)) >= 1:
                        break
                    time.sleep(0.002)
                t_disc0 = time.perf_counter()
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                sock.close()
                while True:
                    d_now = _fetch_gateway_diagnostics(gw_port, token)
                    if (
                        int(d_now.get("active_handlers", 1)) == 0
                        and int(d_now.get("cancelled_rpcs", 0)) > pre_cancelled
                    ):
                        break
                    if time.perf_counter() - t_disc0 > 1.0:
                        break
                    time.sleep(0.001)
                disconnect_cancel_ms = (time.perf_counter() - t_disc0) * 1000.0
                # Vector C: Cross-tenant cancellation isolation + colliding JSON-RPC requestId survival
                victim_msg = mcp_driver._request(
                    "tools/call",
                    "c7p-shared-id",
                    {
                        "name": tool_name,
                        "arguments": {
                            "fixture_case": "short",
                            "tenant_id": "tenant-00",
                            "hold_ms": 1500,
                        },
                    },
                )
                with ThreadPoolExecutor(max_workers=1) as ipool:
                    v_fut = ipool.submit(mcp_driver._http_exchange, gw_port, victim_msg, token)
                    deadline_c = time.perf_counter() + 2.0
                    while time.perf_counter() < deadline_c:
                        if int(_fetch_gateway_diagnostics(gw_port, token).get("active_handlers", 0)) >= 1:
                            break
                        time.sleep(0.002)
                    collide_msg = mcp_driver._request(
                        "tools/call",
                        "c7p-shared-id",
                        {
                            "name": tool_name,
                            "arguments": {
                                "fixture_case": "short",
                                "tenant_id": "tenant-01",
                                "hold_ms": 0,
                            },
                        },
                    )
                    mcp_driver._http_exchange(gw_port, collide_msg, token)
                    atk_conn = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=5.0)
                    try:
                        atk_conn.request(
                            "POST",
                            "/mcp",
                            body=b'{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"c7p-shared-id"}}',
                            headers={
                                "Authorization": f"Bearer {token}",
                                "Content-Type": "application/json",
                                "Mcp-Method": "notifications/cancelled",
                                "MCP-Protocol-Version": mcp_driver.PROTOCOL_VERSION,
                                "Host": f"127.0.0.1:{gw_port}",
                                "Origin": f"http://127.0.0.1:{gw_port}",
                                "X-Athena-Tenant": "tenant-attacker",
                            },
                        )
                        atk_r = atk_conn.getresponse()
                        atk_r.read()
                    finally:
                        atk_conn.close()
                    time.sleep(0.015)
                    survived_cross_tenant_attack = (
                        not v_fut.done()
                        and int(_fetch_gateway_diagnostics(gw_port, token).get("active_handlers", 0)) >= 1
                    )
                    t_own0 = time.perf_counter()
                    own_conn = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=5.0)
                    try:
                        own_conn.request(
                            "POST",
                            "/mcp",
                            body=b'{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"c7p-shared-id"}}',
                            headers={
                                "Authorization": f"Bearer {token}",
                                "Content-Type": "application/json",
                                "Mcp-Method": "notifications/cancelled",
                                "MCP-Protocol-Version": mcp_driver.PROTOCOL_VERSION,
                                "Host": f"127.0.0.1:{gw_port}",
                                "Origin": f"http://127.0.0.1:{gw_port}",
                                "X-Athena-Tenant": "tenant-00",
                            },
                        )
                        own_r = own_conn.getresponse()
                        own_r.read()
                    finally:
                        own_conn.close()
                    v_st, v_dec, _, _ = v_fut.result(timeout=3.0)
                    while _fetch_gateway_diagnostics(gw_port, token).get("active_handlers", 1) != 0:
                        if time.perf_counter() - t_own0 > 1.0:
                            break
                        time.sleep(0.001)
                    colliding_id_cancel_ms = (time.perf_counter() - t_own0) * 1000.0
                    colliding_id_cancelled_cleanly = (
                        v_st == 200
                        and isinstance(v_dec, dict)
                        and "CORE_PROBE_CANCELLED" in json.dumps(v_dec)
                    )

                # Vector D: ATHENA_MCP_PERSISTENT_MAX_CONCURRENCY=8 saturation boundary gate
                cap_port = mcp_driver._reserve_port()
                cap_env = dict(env)
                cap_env["ATHENA_MCP_PERSISTENT_MAX_CONCURRENCY"] = "8"
                cap_proc = subprocess.Popen(
                    [str(rust_bin), "http-persistent", str(cap_port)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    env=cap_env,
                    bufsize=0,
                )
                cap_sbuf = bytearray()

                def _drain_cap_stderr() -> None:
                    assert cap_proc.stderr is not None
                    while True:
                        ck = cap_proc.stderr.read(4096)
                        if not ck:
                            return
                        if len(cap_sbuf) < 65_536:
                            cap_sbuf.extend(ck[: 65_536 - len(cap_sbuf)])

                cap_sthread = threading.Thread(target=_drain_cap_stderr, daemon=True)
                cap_sthread.start()
                cap_admitted = 0
                cap_saturated = 0
                cap_post_active = -1
                try:
                    mcp_driver._wait_for_http(cap_proc, cap_port, cap_sbuf, cap_sthread)
                    cap_bar = threading.Barrier(24)

                    def _one_cap_call(cid: int) -> tuple[bool, bool]:
                        cmsg = mcp_driver._request(
                            "tools/call",
                            f"c7p-cap-{cid}",
                            {
                                "name": tool_name,
                                "arguments": {
                                    "fixture_case": "short",
                                    "tenant_id": f"tenant-{cid % 8:02d}",
                                    "hold_ms": 80,
                                },
                            },
                        )
                        cap_bar.wait(timeout=10.0)
                        cst, cdec, _, _ = mcp_driver._http_exchange(cap_port, cmsg, token)
                        if cst == 200 and isinstance(cdec, dict):
                            ctxt = json.dumps(cdec.get("result", {}))
                            if "CORE_PROBE_ADMISSION_SATURATED" in ctxt:
                                return False, True
                            if '"type"' in ctxt and not bool(cdec.get("result", {}).get("isError")):
                                return True, False
                        return False, False

                    with ThreadPoolExecutor(max_workers=24) as cap_pool:
                        for ok_f, sat_f in [
                            fut.result()
                            for fut in [cap_pool.submit(_one_cap_call, idx) for idx in range(24)]
                        ]:
                            if ok_f:
                                cap_admitted += 1
                            elif sat_f:
                                cap_saturated += 1
                    cap_post_active = int(
                        _fetch_gateway_diagnostics(cap_port, token).get("active_handlers", -1)
                    )
                finally:
                    if cap_proc.poll() is None:
                        cap_proc.terminate()
                        try:
                            cap_proc.wait(timeout=2.0)
                        except subprocess.TimeoutExpired:
                            cap_proc.kill()
                            cap_proc.wait(timeout=2.0)
                    cap_sthread.join(timeout=1.0)
                    _close_proc_pipes(cap_proc)

                # Vector E: Live engine.retrieve_aae(...) mid-flight cancellation (hold_ms=0, slow_origin_ms=2000)
                aae_cancel_req_id = "c7p-cancel-aae-notif-1"
                aae_slow_msg = mcp_driver._request(
                    "tools/call",
                    aae_cancel_req_id,
                    {
                        "name": tool_name,
                        "arguments": {
                            "fixture_case": "short",
                            "tenant_id": "tenant-02",
                            "hold_ms": 0,
                            "slow_origin_ms": 2000,
                        },
                    },
                )
                with ThreadPoolExecutor(max_workers=1) as aae_pool:
                    aae_fut = aae_pool.submit(
                        mcp_driver._http_exchange, gw_port, aae_slow_msg, token
                    )
                    deadline_e1 = time.perf_counter() + 2.0
                    while time.perf_counter() < deadline_e1:
                        if int(_fetch_gateway_diagnostics(gw_port, token).get("active_handlers", 0)) >= 1:
                            break
                        time.sleep(0.002)
                    time.sleep(0.015)
                    aae_notif_body = json.dumps({
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": {"requestId": aae_cancel_req_id, "reason": "slow_origin_timeout"},
                    }, separators=(",", ":")).encode("utf-8")
                    t_aae_c0 = time.perf_counter()
                    aae_c_conn = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=5.0)
                    try:
                        aae_c_conn.request(
                            "POST",
                            "/mcp",
                            body=aae_notif_body,
                            headers={
                                "Authorization": f"Bearer {token}",
                                "Content-Type": "application/json",
                                "Mcp-Method": "notifications/cancelled",
                                "MCP-Protocol-Version": mcp_driver.PROTOCOL_VERSION,
                                "Host": f"127.0.0.1:{gw_port}",
                                "Origin": f"http://127.0.0.1:{gw_port}",
                                "X-Athena-Tenant": "tenant-02",
                            },
                        )
                        aae_c_resp = aae_c_conn.getresponse()
                        aae_c_resp.read()
                        aae_notif_status = aae_c_resp.status
                    finally:
                        aae_c_conn.close()
                    aae_st, aae_dec, _, _ = aae_fut.result(timeout=3.0)
                    while _fetch_gateway_diagnostics(gw_port, token).get("active_handlers", 1) != 0:
                        if time.perf_counter() - t_aae_c0 > 1.0:
                            break
                        time.sleep(0.001)
                    retrieve_aae_notif_cancel_ms = (time.perf_counter() - t_aae_c0) * 1000.0
                retrieve_aae_notif_cancelled_cleanly = (
                    aae_notif_status == 202
                    and aae_st == 200
                    and isinstance(aae_dec, dict)
                    and "CORE_PROBE_CANCELLED" in json.dumps(aae_dec)
                )

                pre_aae_rst_cancelled = int(
                    _fetch_gateway_diagnostics(gw_port, token).get("cancelled_rpcs", 0)
                )
                aae_rst_payload = json.dumps(
                    mcp_driver._request(
                        "tools/call",
                        "c7p-cancel-aae-rst-1",
                        {
                            "name": tool_name,
                            "arguments": {
                                "fixture_case": "short",
                                "tenant_id": "tenant-03",
                                "hold_ms": 0,
                                "slow_origin_ms": 2000,
                            },
                        },
                    ),
                    separators=(",", ":"),
                ).encode("utf-8")
                raw_aae_http = (
                    f"POST /mcp HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{gw_port}\r\n"
                    f"Origin: http://127.0.0.1:{gw_port}\r\n"
                    f"Authorization: Bearer {token}\r\n"
                    f"Accept: application/json, text/event-stream\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Mcp-Method: tools/call\r\n"
                    f"Mcp-Name: {tool_name}\r\n"
                    f"MCP-Protocol-Version: {mcp_driver.PROTOCOL_VERSION}\r\n"
                    f"X-Athena-Tenant: tenant-03\r\n"
                    f"Content-Length: {len(aae_rst_payload)}\r\n"
                    f"\r\n"
                ).encode("ascii") + aae_rst_payload
                aae_sock = socket.create_connection(("127.0.0.1", gw_port), timeout=5.0)
                aae_sock.sendall(raw_aae_http)
                deadline_e2 = time.perf_counter() + 2.0
                while time.perf_counter() < deadline_e2:
                    if int(_fetch_gateway_diagnostics(gw_port, token).get("active_handlers", 0)) >= 1:
                        break
                    time.sleep(0.002)
                time.sleep(0.015)
                t_aae_rst0 = time.perf_counter()
                aae_sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                aae_sock.close()
                while True:
                    d_aae = _fetch_gateway_diagnostics(gw_port, token)
                    if (
                        int(d_aae.get("active_handlers", 1)) == 0
                        and int(d_aae.get("cancelled_rpcs", 0)) > pre_aae_rst_cancelled
                    ):
                        break
                    if time.perf_counter() - t_aae_rst0 > 1.0:
                        break
                    time.sleep(0.001)
                retrieve_aae_disconnect_cancel_ms = (time.perf_counter() - t_aae_rst0) * 1000.0
                time.sleep(0.015)

                # Vector F: Same-tenant SingleFlight leader cancellation must not fail uncancelled follower
                sf_leader_id = "c7p-sf-leader-1"
                sf_follower_id = "c7p-sf-follower-1"
                sf_leader_msg = mcp_driver._request(
                    "tools/call",
                    sf_leader_id,
                    {
                        "name": tool_name,
                        "arguments": {
                            "fixture_case": "short",
                            "tenant_id": "tenant-04",
                            "query": "c7-shared-slow:vec_f_coalesce",
                            "hold_ms": 0,
                            "slow_origin_ms": 280,
                        },
                    },
                )
                sf_follower_msg = mcp_driver._request(
                    "tools/call",
                    sf_follower_id,
                    {
                        "name": tool_name,
                        "arguments": {
                            "fixture_case": "short",
                            "tenant_id": "tenant-04",
                            "query": "c7-shared-slow:vec_f_coalesce",
                            "hold_ms": 0,
                            "slow_origin_ms": 280,
                        },
                    },
                )
                with ThreadPoolExecutor(max_workers=2) as sf_pool:
                    sf_f1 = sf_pool.submit(mcp_driver._http_exchange, gw_port, sf_leader_msg, token)
                    time.sleep(0.025)
                    sf_f2 = sf_pool.submit(mcp_driver._http_exchange, gw_port, sf_follower_msg, token)
                    deadline_sf = time.perf_counter() + 2.0
                    while time.perf_counter() < deadline_sf:
                        if int(_fetch_gateway_diagnostics(gw_port, token).get("active_handlers", 0)) >= 2:
                            break
                        time.sleep(0.002)
                    time.sleep(0.015)
                    sf_cancel_body = json.dumps({
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": {"requestId": sf_leader_id, "reason": "leader_cancelled_only"},
                    }, separators=(",", ":")).encode("utf-8")
                    sf_c_conn = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=5.0)
                    try:
                        sf_c_conn.request(
                            "POST",
                            "/mcp",
                            body=sf_cancel_body,
                            headers={
                                "Authorization": f"Bearer {token}",
                                "Content-Type": "application/json",
                                "Mcp-Method": "notifications/cancelled",
                                "MCP-Protocol-Version": mcp_driver.PROTOCOL_VERSION,
                                "Host": f"127.0.0.1:{gw_port}",
                                "Origin": f"http://127.0.0.1:{gw_port}",
                                "X-Athena-Tenant": "tenant-04",
                            },
                        )
                        sf_c_resp = sf_c_conn.getresponse()
                        sf_c_resp.read()
                        sf_notif_st = sf_c_resp.status
                    finally:
                        sf_c_conn.close()
                    sf_l_st, sf_l_dec, _, _ = sf_f1.result(timeout=4.0)
                    sf_fol_st, sf_fol_dec, _, _ = sf_f2.result(timeout=4.0)
                sf_follower_txt = json.dumps(sf_fol_dec) if isinstance(sf_fol_dec, dict) else ""
                sf_follower_survived = (
                    sf_notif_st == 202
                    and sf_l_st == 200
                    and isinstance(sf_l_dec, dict)
                    and "CORE_PROBE_CANCELLED" in json.dumps(sf_l_dec)
                    and sf_fol_st == 200
                    and isinstance(sf_fol_dec, dict)
                    and not sf_fol_dec.get("result", {}).get("isError", True)
                    and "c7_slow_vec_f_coalesce" in sf_follower_txt
                )

                origin_host, origin_port_s = str(banner["listening_addr"]).rsplit(":", 1)
                ssl_ctx = ssl.create_default_context(cafile=str(banner["ca_pem_path"]))
                ssl_ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
                ssl_ctx.set_alpn_protocols(["http/1.1"])
                with socket.create_connection((origin_host, int(origin_port_s)), timeout=5.0) as osock:
                    with ssl_ctx.wrap_socket(osock, server_hostname="origin.athena.test") as tsock:
                        tsock.sendall(
                            b"GET /__metrics HTTP/1.1\r\nHost: origin.athena.test\r\nConnection: close\r\n\r\n"
                        )
                        obuf = bytearray()
                        while True:
                            ochunk = tsock.recv(4096)
                            if not ochunk:
                                break
                            obuf.extend(ochunk)
                _, _, obody = bytes(obuf).partition(b"\r\n\r\n")
                origin_c7_metrics = json.loads(obody.decode("utf-8"))
                origin_paced_aborts = int(origin_c7_metrics.get("paced_aborts", 0))

                final_diag = _fetch_gateway_diagnostics(gw_port, token)
                return {
                    "mode": "persistent_multitenant_streamable_http",
                    "max_concurrency_configured": 512,
                    "aae_validated_tenants": validated_tenants,
                    "cold_32_tenant_warmup_ms": cold_warmup_ms,
                    "keepalive_reused_rpcs": keepalive_reused_ok,
                    "security_boundaries": security_boundaries,
                    "concurrency_sweep": sweep_rows,
                    "max_concurrency_cap_gate": {
                        "configured_cap": 8,
                        "burst_callers": 24,
                        "admitted_success": cap_admitted,
                        "admission_saturated": cap_saturated,
                        "post_burst_active_handlers": cap_post_active,
                    },
                    "cancellation": {
                        "notification_cancel_ms": notification_cancel_ms,
                        "notification_cancelled_cleanly": hold_cancelled_cleanly,
                        "disconnect_cancel_ms": disconnect_cancel_ms,
                        "retrieve_aae_notification_cancel_ms": retrieve_aae_notif_cancel_ms,
                        "retrieve_aae_notification_cancelled_cleanly": retrieve_aae_notif_cancelled_cleanly,
                        "retrieve_aae_disconnect_cancel_ms": retrieve_aae_disconnect_cancel_ms,
                        "origin_paced_aborts_observed": origin_paced_aborts,
                        "singleflight_follower_survived_leader_cancel": sf_follower_survived,
                        "cross_tenant_cancel_isolated": survived_cross_tenant_attack,
                        "colliding_id_cancel_ms": colliding_id_cancel_ms,
                        "colliding_id_cancelled_cleanly": colliding_id_cancelled_cleanly,
                        "post_cancel_active_handlers": int(final_diag.get("active_handlers", -1)),
                    },
                    "diagnostics": final_diag,
                }
            finally:
                if gw_proc.poll() is None:
                    gw_proc.terminate()
                    try:
                        gw_proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        gw_proc.kill()
                        gw_proc.wait(timeout=2.0)
                stderr_thread.join(timeout=1.0)
                _close_proc_pipes(gw_proc)


def _remote_mcp_http_connection(
    scheme: str, host: str, port: int, *, verify: bool | str | Path | None = None, timeout_s: float = 30.0,
) -> http.client.HTTPConnection:
    if scheme == "https":
        return http.client.HTTPSConnection(host, port, timeout=timeout_s, context=_build_sut_ssl_context(verify))
    if scheme == "http" and _is_loopback_host(host):
        return http.client.HTTPConnection(host, port, timeout=timeout_s)
    raise ValueError(f"Refusing non-TLS remote SUT_MCP_URL scheme {scheme!r} for host {host!r}")


def _remote_mcp_exchange(
    mcp_url: str,
    message: dict[str, Any] | None,
    token: str,
    *,
    method: str = "POST",
    path_override: str | None = None,
    verify: bool | str | Path | None = None,
    timeout_s: float = 30.0,
    host_override: str | None = None,
    origin_override: str | None = None,
    header_version: str | None = mcp_driver.PROTOCOL_VERSION,
    extra_headers: Mapping[str, str] | None = None,
    auto_tenant_header: bool = True,
) -> tuple[int, dict[str, Any] | None, bytes, int]:
    parsed = urlparse(mcp_url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http") or not parsed.hostname:
        raise ValueError(f"Invalid SUT_MCP_URL: {mcp_url!r}")
    host, port = parsed.hostname, parsed.port or (443 if scheme == "https" else 80)
    netloc = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    base_path = parsed.path.rstrip("/") or "/mcp"
    req_path = path_override if path_override is not None else base_path
    origin_val = origin_override if origin_override is not None else f"{scheme}://{netloc}"
    headers: dict[str, str] = {
        "Accept": "application/json, text/event-stream",
        "Authorization": f"Bearer {token}",
        "Host": host_override if host_override is not None else netloc,
    }
    if origin_val != "__OMIT__":
        headers["Origin"] = origin_val
    body_bytes: bytes | None = None
    if message is not None:
        body_bytes = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
        if isinstance(message.get("method"), str):
            headers["Mcp-Method"] = str(message["method"])
        if header_version is not None:
            headers["MCP-Protocol-Version"] = header_version
        params = message.get("params")
        if isinstance(params, dict) and isinstance(params.get("name"), str):
            headers["Mcp-Name"] = str(params["name"])
        if auto_tenant_header and message.get("method") == "tools/call" and isinstance(params, dict):
            arguments = params.get("arguments")
            if isinstance(arguments, dict):
                tenant_id = arguments.get("tenant_id")
                explicit = any(str(k).lower() == "x-athena-tenant" for k in (extra_headers or ()))
                if not explicit and isinstance(tenant_id, str) and tenant_id.strip():
                    headers["X-Athena-Tenant"] = tenant_id.strip()
    if extra_headers is not None:
        for k, v in extra_headers.items():
            for existing in [ek for ek in headers if ek.lower() == str(k).lower()]:
                del headers[existing]
            headers[str(k)] = str(v)

    t0_ns = time.perf_counter_ns()
    conn = _remote_mcp_http_connection(scheme, host, port, verify=verify, timeout_s=timeout_s)
    try:
        conn.request(method, req_path, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(262_144)
        elapsed_ns = time.perf_counter_ns() - t0_ns
        decoded: dict[str, Any] | None = None
        if raw.strip():
            ctype = (resp.getheader("content-type", "") or "").lower()
            if "text/event-stream" in ctype:
                decoded = mcp_driver._decode_sse_response(raw, (message or {}).get("id"))
            else:
                try:
                    obj = json.loads(raw.decode("utf-8"))
                    if isinstance(obj, dict):
                        decoded = obj
                except (UnicodeDecodeError, json.JSONDecodeError):
                    decoded = None
        return resp.status, decoded, raw, elapsed_ns
    finally:
        conn.close()


def _extract_mcp_result(status: int, dec: dict[str, Any] | None) -> tuple[bool, bool]:
    if status != 200 or not isinstance(dec, dict):
        return False, False
    res_obj = dec.get("result", {})
    is_err = bool(res_obj.get("isError"))
    content = res_obj.get("content", [])
    txt = str(content[0].get("text", "")) if (isinstance(content, list) and content and isinstance(content[0], dict)) else ""
    if "CORE_PROBE_ADMISSION_SATURATED" in txt:
        return False, True
    if not is_err and '"type":' in txt:
        return True, False
    return False, False


def _run_remote_mcp_gateway_suite(
    mcp_url: str, *, token: str | None, verify: bool | str | Path | None,
    wan_profile: str | None, concurrency_levels: tuple[int, ...], timeout_s: float,
) -> dict[str, Any]:
    if not token or not token.strip():
        raise ValueError("ATHENA_L03_AUTH_TOKEN is required when SUT_MCP_URL is set")
    if timeout_s <= 0.0:
        raise ValueError(f"timeout_s must be > 0, got {timeout_s}")
    eff_verify = resolve_tls_verify(verify)
    parsed = urlparse(mcp_url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http") or not parsed.hostname:
        raise ValueError(f"Invalid SUT_MCP_URL: {mcp_url!r}")
    host, port = parsed.hostname, parsed.port or (443 if scheme == "https" else 80)
    netloc = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    base_path = parsed.path.rstrip("/") or "/mcp"
    diag_path = f"{base_path}/diagnostics"
    tool_name = mcp_driver.CONTRACT["tool_name"]

    disc_msg = mcp_driver._request("server/discover", "c7r-disc-1", {})
    st_unauth, _, _, _ = _remote_mcp_exchange(mcp_url, disc_msg, "invalid-token", verify=eff_verify, timeout_s=timeout_s)
    st_origin_mcp, _, _, _ = _remote_mcp_exchange(mcp_url, disc_msg, token, verify=eff_verify, timeout_s=timeout_s, origin_override="https://attacker.invalid")
    st_origin_diag, _, _, _ = _remote_mcp_exchange(mcp_url, None, token, method="GET", path_override=diag_path, verify=eff_verify, timeout_s=timeout_s, origin_override="https://attacker.invalid")
    st_rebind_diag, _, _, _ = _remote_mcp_exchange(mcp_url, None, token, method="GET", path_override=diag_path, verify=eff_verify, timeout_s=timeout_s, host_override=f"evil-rebind.attacker.invalid:{port}", origin_override="__OMIT__")
    st_legacy, _, _, _ = _remote_mcp_exchange(mcp_url, mcp_driver._legacy_initialize("c7r-leg-1"), token, verify=eff_verify, timeout_s=timeout_s, header_version="2025-11-25")
    st_bogus_cancel, _, _, _ = _remote_mcp_exchange(mcp_url, {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": "x"}}, token, path_override=f"{base_path}/bogus", verify=eff_verify, timeout_s=timeout_s)
    security_boundaries = {
        "unauthorized_401": st_unauth == 401,
        "bad_origin_mcp_403": st_origin_mcp == 403,
        "bad_origin_diagnostics_403": st_origin_diag == 403,
        "dns_rebind_host_diagnostics_403": st_rebind_diag == 403,
        "legacy_protocol_400": st_legacy == 400,
        "bogus_cancel_path_404": st_bogus_cancel == 404,
    }

    t_warm0 = time.perf_counter()
    validated_tenants = 0
    for tidx in range(32):
        tenant_id = f"tenant-{tidx:02d}"
        w_msg = mcp_driver._request("tools/call", f"c7r-warm-{tidx}", {"name": tool_name, "arguments": {"fixture_case": "short", "tenant_id": tenant_id}})
        w_st, w_dec, _, _ = _remote_mcp_exchange(mcp_url, w_msg, token, verify=eff_verify, timeout_s=timeout_s)
        ok_w, _ = _extract_mcp_result(w_st, w_dec)
        if ok_w:
            validated_tenants += 1
    cold_warmup_ms = (time.perf_counter() - t_warm0) * 1000.0

    keepalive_reused_ok = 0
    ka_conn = _remote_mcp_http_connection(scheme, host, port, verify=eff_verify, timeout_s=timeout_s)
    try:
        for kidx in range(8):
            tenant_id = f"tenant-{kidx:02d}"
            ka_body = json.dumps(
                mcp_driver._request("tools/call", f"c7r-ka-{kidx}", {"name": tool_name, "arguments": {"fixture_case": "short", "tenant_id": tenant_id}}),
                separators=(",", ":"),
            ).encode("utf-8")
            ka_conn.request(
                "POST", base_path, body=ka_body,
                headers={
                    "Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json", "Connection": "keep-alive",
                    "Mcp-Method": "tools/call", "Mcp-Name": tool_name,
                    "MCP-Protocol-Version": mcp_driver.PROTOCOL_VERSION,
                    "Host": netloc, "Origin": f"{scheme}://{netloc}", "X-Athena-Tenant": tenant_id,
                },
            )
            ka_resp = ka_conn.getresponse()
            ka_raw = ka_resp.read(131_072)
            if ka_resp.status == 200 and b'"type":' in ka_raw:
                keepalive_reused_ok += 1
    finally:
        ka_conn.close()

    def _one_remote_call(req_id: str, tenant_id: str, barrier: threading.Barrier | None = None) -> tuple[int, bool, bool, float]:
        msg = mcp_driver._request("tools/call", req_id, {"name": tool_name, "arguments": {"fixture_case": "short", "tenant_id": tenant_id}})
        if barrier is not None:
            barrier.wait(timeout=max(15.0, timeout_s))
        t0_call_ns = time.perf_counter_ns()
        try:
            st, dec, _, elapsed_ns = _remote_mcp_exchange(mcp_url, msg, token, verify=eff_verify, timeout_s=timeout_s)
        except (OSError, http.client.HTTPException, TimeoutError):
            return 0, False, False, (time.perf_counter_ns() - t0_call_ns) / 1_000_000.0
        is_ok, is_sat = _extract_mcp_result(st, dec)
        return st, is_ok, is_sat, elapsed_ns / 1_000_000.0

    sweep_rows: list[dict[str, Any]] = []
    for conc in concurrency_levels:
        wave_t0 = [time.perf_counter()]
        wave_barrier = threading.Barrier(conc, action=lambda: wave_t0.__setitem__(0, time.perf_counter()))
        lats: list[float] = []
        http_200 = admitted = saturated = errors = 0
        with ThreadPoolExecutor(max_workers=min(conc, 512)) as pool:
            futs = [pool.submit(_one_remote_call, f"c7r-{conc}-{i}", f"tenant-{i % 32:02d}", wave_barrier) for i in range(conc)]
            for fut in as_completed(futs):
                st, ok_flag, sat_flag, ms = fut.result()
                lats.append(ms)
                if st == 200:
                    http_200 += 1
                if ok_flag:
                    admitted += 1
                elif sat_flag:
                    saturated += 1
                else:
                    errors += 1
        wall_s = max(time.perf_counter() - wave_t0[0], 1e-6)
        lats.sort()
        sweep_rows.append({
            "concurrency": conc, "http_200": http_200, "admitted_success": admitted,
            "admission_saturated": saturated, "errors": errors,
            "throughput_rps": conc / wall_s, "admitted_rps": admitted / wall_s,
            "p50_ms": lats[len(lats) // 2],
            "p95_ms": lats[min(len(lats) - 1, (len(lats) * 95) // 100)],
            "p99_ms": lats[min(len(lats) - 1, (len(lats) * 99) // 100)],
        })

    cancel_id = "c7r-cancel-notif-1"
    hold_ms = 3000 if (wan_profile and "180" in wan_profile) else 1500
    hold_msg = mcp_driver._request("tools/call", cancel_id, {"name": tool_name, "arguments": {"fixture_case": "short", "tenant_id": "tenant-00", "hold_ms": hold_ms}})
    with ThreadPoolExecutor(max_workers=1) as cpool:
        hold_fut = cpool.submit(_remote_mcp_exchange, mcp_url, hold_msg, token, verify=eff_verify, timeout_s=timeout_s)
        deadline = time.perf_counter() + min(10.0, timeout_s)
        while time.perf_counter() < deadline:
            d_st, d_dec, _, _ = _remote_mcp_exchange(mcp_url, None, token, method="GET", path_override=diag_path, verify=eff_verify, timeout_s=timeout_s, origin_override="__OMIT__")
            if d_st == 200 and isinstance(d_dec, dict) and int(d_dec.get("active_handlers", 0)) >= 1:
                break
            time.sleep(0.01)
        t_c0 = time.perf_counter()
        notif_st, _, _, _ = _remote_mcp_exchange(mcp_url, {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": cancel_id, "reason": "remote_c7"}}, token, verify=eff_verify, timeout_s=timeout_s, extra_headers={"X-Athena-Tenant": "tenant-00"})
        hold_st, hold_dec, _, _ = hold_fut.result(timeout=max(5.0, timeout_s))
        notification_cancel_ms = (time.perf_counter() - t_c0) * 1000.0
    hold_cancelled_cleanly = notif_st == 202 and hold_st == 200 and isinstance(hold_dec, dict) and "CORE_PROBE_CANCELLED" in json.dumps(hold_dec)

    diag_st, final_diag, _, _ = _remote_mcp_exchange(mcp_url, None, token, method="GET", path_override=diag_path, verify=eff_verify, timeout_s=timeout_s, origin_override="__OMIT__")
    if diag_st != 200 or not isinstance(final_diag, dict):
        raise RuntimeError(f"Remote diagnostics GET {diag_path} failed: HTTP {diag_st}")

    return {
        "protocol": V5_PROTOCOL, "suite": "C7", "mode": "remote_vpc_tls_persistent_gateway",
        "remote_sut": True, "sut_mcp_url": mcp_url,
        "ca_pem_path": eff_verify if isinstance(eff_verify, str) else None,
        "tls_verified": scheme == "https", "wan_profile": wan_profile, "timeout_s": timeout_s,
        "aae_validated_tenants": validated_tenants, "cold_32_tenant_warmup_ms": cold_warmup_ms,
        "keepalive_reused_rpcs": keepalive_reused_ok, "security_boundaries": security_boundaries,
        "concurrency_sweep": sweep_rows,
        "cancellation": {
            "notification_cancel_ms": notification_cancel_ms,
            "notification_cancelled_cleanly": hold_cancelled_cleanly,
            "post_cancel_active_handlers": int(final_diag.get("active_handlers", -1)),
        },
        "diagnostics": final_diag,
    }


def run_suite_c7(
    *,
    concurrency_levels: tuple[int, ...] | None = None,
    sut_mcp_url: str | None = None,
    ca_pem_path: str | Path | None = None,
    auth_token: str | None = None,
    wan_profile: str | None = None,
    timeout_s: float | None = None,
) -> dict[str, Any]:
    eff_mcp_url = (sut_mcp_url if sut_mcp_url is not None else os.environ.get("SUT_MCP_URL", "")).strip() or None
    if eff_mcp_url is not None:
        eff_levels = concurrency_levels if concurrency_levels is not None else (1, 4, 16, 64, 128, 256, 512)
        eff_token = (auth_token if auth_token is not None else os.environ.get("ATHENA_L03_AUTH_TOKEN", "")).strip() or None
        eff_wan = (wan_profile if wan_profile is not None else os.environ.get("WAN_PROFILE", "")).strip() or None
        eff_timeout = float(timeout_s if timeout_s is not None else os.environ.get("ATHENA_SUT_TIMEOUT_S", "30.0"))
        return _run_remote_mcp_gateway_suite(
            eff_mcp_url, token=eff_token, verify=ca_pem_path, wan_profile=eff_wan,
            concurrency_levels=eff_levels, timeout_s=eff_timeout,
        )
    if concurrency_levels is None:
        concurrency_levels = (1, 8, 32, 64, 128, 256)
    rust_bin = ensure_mcp_rust_bin()
    core_probe = ensure_core_probe_bin()
    token = secrets.token_urlsafe(32)
    port = mcp_driver._reserve_port()
    proc, stderr_buf, stderr_thread = mcp_driver._spawn(
        [str(rust_bin), "http", str(port)],
        token,
        core_probe,
        stdio=False,
        max_inflight=8,
    )
    sweep_rows: list[dict[str, Any]] = []
    try:
        mcp_driver._wait_for_http(proc, port, stderr_buf, stderr_thread)
        tool_name = mcp_driver.CONTRACT["tool_name"]

        def _one_call(
            req_id: str,
            barrier: threading.Barrier | None = None,
        ) -> tuple[int, bool, bool, float]:
            msg = mcp_driver._request(
                "tools/call",
                req_id,
                {"name": tool_name, "arguments": {"fixture_case": "short"}},
            )
            if barrier is not None:
                barrier.wait(timeout=15.0)
            status, decoded, _, elapsed_ns = mcp_driver._http_exchange(port, msg, token)
            is_sat = False
            is_ok = False
            if status == 200 and isinstance(decoded, dict):
                res_obj = decoded.get("result", {})
                is_err = bool(res_obj.get("isError"))
                txt = json.dumps(res_obj)
                if "CORE_PROBE_ADMISSION_SATURATED" in txt:
                    is_sat = True
                elif not is_err:
                    is_ok = True
            return status, is_ok, is_sat, elapsed_ns / 1_000_000.0

        for conc in concurrency_levels:
            sub_t0 = [time.perf_counter()]
            sub_barrier = threading.Barrier(
                conc, action=lambda: sub_t0.__setitem__(0, time.perf_counter())
            )
            lats: list[float] = []
            http_200 = 0
            admitted = 0
            saturated = 0
            errors = 0
            with ThreadPoolExecutor(max_workers=min(conc, 256)) as pool:
                futs = [pool.submit(_one_call, f"c7-{conc}-{i}", sub_barrier) for i in range(conc)]
                for fut in as_completed(futs):
                    st, ok_flag, sat_flag, ms = fut.result()
                    lats.append(ms)
                    if st == 200:
                        http_200 += 1
                    if ok_flag:
                        admitted += 1
                    elif sat_flag:
                        saturated += 1
                    else:
                        errors += 1
            wall_s = max(time.perf_counter() - sub_t0[0], 1e-6)
            lats.sort()
            sweep_rows.append({
                "concurrency": conc,
                "http_200": http_200,
                "admitted_success": admitted,
                "admission_saturated": saturated,
                "errors": errors,
                "throughput_rps": conc / wall_s,
                "admitted_rps": admitted / wall_s,
                "p50_ms": lats[len(lats) // 2],
                "p95_ms": lats[min(len(lats) - 1, (len(lats) * 95) // 100)],
                "p99_ms": lats[min(len(lats) - 1, (len(lats) * 99) // 100)],
            })
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
        stderr_thread.join(timeout=1.0)
        _close_proc_pipes(proc)

    disconnect_controls = mcp_driver._run_http_disconnect_controls(
        rust_bin, Path(sys.executable), Path("unused"), sdks=("rust",)
    )
    persistent_gw = _run_persistent_gateway_benchmark(rust_bin, core_probe, concurrency_levels)
    sub_peak = sweep_rows[-1]
    pers_peak = persistent_gw["concurrency_sweep"][-1]
    sub_adm_rps = max(float(sub_peak["admitted_rps"]), 1e-6)
    pers_adm_rps = float(pers_peak["admitted_rps"])
    max_c = max(int(pers_peak["concurrency"]), 1)
    cliff_comparison = {
        "max_concurrency_tested": int(pers_peak["concurrency"]),
        "subprocess_admitted_at_max_conc": int(sub_peak["admitted_success"]),
        "subprocess_saturated_at_max_conc": int(sub_peak["admission_saturated"]),
        "subprocess_saturation_rate_at_max_conc": float(sub_peak["admission_saturated"]) / max_c,
        "persistent_admitted_at_max_conc": int(pers_peak["admitted_success"]),
        "persistent_saturated_at_max_conc": int(pers_peak["admission_saturated"]),
        "persistent_saturation_rate_at_max_conc": float(pers_peak["admission_saturated"]) / max_c,
        "subprocess_admitted_rps": float(sub_peak["admitted_rps"]),
        "persistent_admitted_rps": pers_adm_rps,
        "admitted_throughput_speedup_ratio": pers_adm_rps / sub_adm_rps,
    }
    return {
        "protocol": V5_PROTOCOL,
        "suite": "C7",
        "max_inflight_configured": 8,
        "concurrency_sweep": sweep_rows,
        "cancellation_disconnect": disconnect_controls[0],
        "subprocess_per_rpc_cliff": {
            "mode": "rmcp_subprocess_per_rpc",
            "max_inflight_configured": 8,
            "concurrency_sweep": sweep_rows,
            "cancellation_disconnect": disconnect_controls[0],
        },
        "persistent_streamable_http_gateway": persistent_gw,
        "cliff_comparison": cliff_comparison,
    }


def generate_linked_table_html(rows: int, *, inside_main: bool = False) -> str:
    tag = "main" if inside_main else "div"
    tr_list = [
        f'<tr><td>30-015-{i:05d}</td><td><a href="/wiki/Well_{i}">Well {i}</a></td>'
        f'<td><a href="/wiki/Op_{i % 64}">Operator {i % 64}</a></td><td>Permian</td></tr>'
        for i in range(rows)
    ]
    return (
        "<!doctype html><html><head><title>Minimal Linked Table O(N^2) Poison Pill</title></head>"
        f'<body><{tag} id="content" class="mw-body"><h1>Eddy County Wells</h1>'
        '<table class="wikitable sortable"><thead><tr><th>API</th><th>Well</th><th>Operator</th><th>Field</th></tr></thead>'
        "<tbody>" + "".join(tr_list) + f"</tbody></table></{tag}></body></html>"
    )


def verify_poison_pill_manifest(poison_dir: Path = POISON_PILLS_DIR) -> dict[str, Any]:
    manifest_path = poison_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    verified_files: list[dict[str, Any]] = []
    for item in manifest["files"]:
        fp = poison_dir / item["filename"]
        raw = fp.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if len(raw) != item["bytes"] or digest != item["sha256"]:
            raise ValueError(f"poison_pill integrity mismatch for {item['filename']}")
        verified_files.append({"filename": item["filename"], "bytes": len(raw), "sha256": digest})
    cursor_warc = poison_dir / "cc_2026_43_00432_cursor_544317574.warc.gz"
    rel_response_offset = 544_318_512 - 544_317_574
    member = warc_ingest.read_member_at(cursor_warc, rel_response_offset)
    warc_rec = warc_ingest.parse_warc_record(member)
    http_resp = warc_ingest.parse_http_response(warc_rec.block)
    extracted_sha256 = hashlib.sha256(http_resp.payload).hexdigest()
    pinned_html_sha256 = hashlib.sha256(
        (poison_dir / "eddy_county_new_mexico_response_544318512.html").read_bytes()
    ).hexdigest()
    if extracted_sha256 != pinned_html_sha256:
        raise ValueError("WARC cursor 544317574 -> 544318512 payload SHA-256 mismatch")
    return {
        "verified_files": verified_files,
        "warc_cursor_offset": 544_317_574,
        "warc_response_offset": 544_318_512,
        "target_uri": warc_rec.headers.get("warc-target-uri", ""),
        "extracted_html_bytes": len(http_resp.payload),
        "extracted_html_sha256": extracted_sha256,
    }


def run_suite_c8(
    *,
    poison_dir: Path = POISON_PILLS_DIR,
    scaling_rows: tuple[int, ...] = (256, 512, 1024, 2048, 4096),
    p_cores: int = 4,
    poison_count: int | None = None,
) -> dict[str, Any]:
    provenance = verify_poison_pill_manifest(poison_dir)
    poison_html = poison_dir / "eddy_county_new_mexico_response_544318512.html"
    min_repro = poison_dir / "minimized_non_main_linked_table_4096rows.html"
    with tempfile.TemporaryDirectory(prefix="athena-c8-scale-") as tmp:
        tmp_dir = Path(tmp)
        pairs: list[dict[str, Any]] = []
        for r in scaling_rows:
            un_p = tmp_dir / f"unwrapped_{r}.html"
            wr_p = tmp_dir / f"wrapped_{r}.html"
            un_p.write_text(generate_linked_table_html(r, inside_main=False), encoding="utf-8")
            wr_p.write_text(generate_linked_table_html(r, inside_main=True), encoding="utf-8")
            pairs.append({"rows": r, "unwrapped_path": str(un_p), "wrapped_path": str(wr_p)})
        out = invoke_service_probe_v5(
            {
                "suite": "C8",
                "params": {
                    "scaling_pairs": pairs,
                    "minimized_reproducer_path": str(min_repro),
                    "poison_html_path": str(poison_html),
                    "p_cores": p_cores,
                    "poison_count": max(p_cores, 4) if poison_count is None else poison_count,
                    "watchdog_ms": 50,
                    "benign_count": 32,
                },
            },
            timeout_s=180.0,
        )
    out["forensic_provenance"] = provenance
    out["forensic_root_cause"] = {
        "file": "src/projection.rs",
        "lines": "1316-1362, 1438-1441",
        "function": "is_navigation_table_cell",
        "complexity": "O(C_linked * |V_table|)",
    }
    return out


SUITE_RUNNERS = {
    "C1": run_suite_c1,
    "C2": run_suite_c2,
    "C3": run_suite_c3,
    "C4": run_suite_c4,
    "C5": run_suite_c5,
    "C6": run_suite_c6,
    "C7": run_suite_c7,
    "C8": run_suite_c8,
}


def run_all_suites_v5(
    *,
    suites: tuple[str, ...] = ("C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8"),
    jsonl_out: Path | None = None,
    c6_steps: int = 1_000_000,
    timeout_s: float | None = None,
) -> dict[str, dict[str, Any]]:
    if c6_steps < 1:
        raise ValueError(f"c6_steps must be >= 1, got {c6_steps}")
    if timeout_s is not None and timeout_s <= 0.0:
        raise ValueError(f"timeout_s must be > 0, got {timeout_s}")
    results: dict[str, dict[str, Any]] = {}
    for sid in suites:
        runner = SUITE_RUNNERS.get(sid)
        if runner is None:
            raise ValueError(f"unknown suite ID: {sid}")
        if sid == "C6":
            res = run_suite_c6(bandit_steps=c6_steps)
        elif sid == "C2":
            res = run_suite_c2(timeout_s=timeout_s)
        elif sid == "C7":
            res = run_suite_c7(timeout_s=timeout_s)
        else:
            res = runner()
        results[sid] = res
        if jsonl_out is not None:
            jsonl_out.parent.mkdir(parents=True, exist_ok=True)
            with jsonl_out.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(res, separators=(",", ":")) + "\n")
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--suite",
        action="append",
        choices=tuple(SUITE_RUNNERS.keys()),
        help="Suite(s) to execute; defaults to C1..C8.",
    )
    parser.add_argument("--jsonl-out", type=Path, default=None, help="Optional JSONL telemetry output path.")
    parser.add_argument(
        "--c6-steps",
        type=int,
        default=1_000_000,
        help="Bandit replay steps for Suite C6 (default: 1000000).",
    )
    parser.add_argument(
        "--timeout-s",
        type=float,
        default=None,
        help="Optional per-request / probe timeout in seconds (overrides SUT defaults).",
    )
    parser.add_argument("--internal-c4-worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--internal-c5-netns-worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.c6_steps < 1:
        parser.error("--c6-steps must be >= 1")
    if args.internal_c4_worker:
        c4_out = _run_c4_inner_worker()
        if not c4_out.get("rfc1951_fcheck_collision", {}).get("live_collision_rejected"):
            return 1
        zb4 = c4_out.get("streaming_zip_bomb", {})
        if (
            not zb4.get("bounded_decode_rejected_too_large")
            or not zb4.get("aborted_mid_stream")
            or not zb4.get("h2_stream_reset_observed")
        ):
            return 1
        if not c4_out.get("h2_transport_assertions", {}).get("alpn_h2_exclusively_used"):
            return 1
        if not c4_out.get("streaming_bounded_buf_cap_triggered"):
            return 1
        if not c4_out.get("truncated_200_stream_error_detected"):
            return 1
        print(json.dumps(c4_out, separators=(",", ":")))
        return 0
    if args.internal_c5_netns_worker:
        c5_out = _run_c5_inner_worker()
        if not c5_out["tarpit_recovery"]["aborted_on_deadline"]:
            return 1
        if c5_out["ssrf_dual_stack_matrix"]["unexpected_private_or_special_admissions"] != 0:
            return 1
        if not c5_out.get("h2_flood_assertions", {}).get("all_floods_contained_and_recovered"):
            return 1
        ft = c5_out.get("h2_frame_torture_metrics", {})
        if (
            int(ft.get("settings_frames_sent", 0)) < 2048
            or int(ft.get("ping_frames_sent", 0)) < 2048
            or int(ft.get("continuation_frames_sent", 0)) < 64
        ):
            return 1
        zb = c5_out.get("bounded_zip_bomb", {})
        if (
            not zb.get("bounded_decode_rejected_too_large")
            or not zb.get("aborted_mid_stream")
            or not zb.get("h2_stream_reset_observed")
        ):
            return 1
        print(json.dumps(c5_out, separators=(",", ":")))
        return 0
    selected = tuple(args.suite) if args.suite else tuple(SUITE_RUNNERS.keys())
    results = run_all_suites_v5(
        suites=selected,
        jsonl_out=args.jsonl_out,
        c6_steps=args.c6_steps,
        timeout_s=args.timeout_s,
    )
    print(json.dumps({"protocol": V5_PROTOCOL, "suites": results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())