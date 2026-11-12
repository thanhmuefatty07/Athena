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
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Iterator

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cloud_experiments import warc_ingest
from cloud_experiments.mcp_sdk import driver as mcp_driver

V5_PROTOCOL = "athena-cloud-suites-v5/1"
LINUX_GATE_NOT_RUN = "[NOT_RUN — requires Linux kernel cgroups v2 / netns]"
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
    env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "4")
    return env


def ensure_h2_torture_origin_bin() -> Path:
    manifest = REPO_ROOT / "cloud_experiments" / "h2_torture_origin" / "Cargo.toml"
    bin_path = manifest.parent / "target" / "release" / "h2_torture_origin"
    if not bin_path.is_file():
        subprocess.run(
            ["cargo", "build", "--release", "--locked", "--offline", "--manifest-path", str(manifest)],
            env=_cargo_env(),
            check=True,
        )
    return bin_path


def ensure_core_probe_bin() -> Path:
    bin_path = REPO_ROOT / "target" / "release" / "core_probe"
    if not bin_path.is_file():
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
    if not bin_path.is_file():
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


def invoke_service_probe_v5(payload: dict[str, Any], *, timeout_s: float = 120.0) -> dict[str, Any]:
    bin_path = ensure_service_probe_bin()
    payload = {"protocol": V5_PROTOCOL, **payload}
    with tempfile.TemporaryDirectory(prefix="athena-v5-sp-") as tmp:
        inp = Path(tmp) / "input.json"
        inp.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
        res = subprocess.run(
            [str(bin_path), str(inp)],
            capture_output=True,
            text=True,
            timeout=timeout_s,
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


def build_linux_cgroup_v2_faf_argv(
    inner_argv: list[str],
    memory_max_bytes: int = 256 * 1024 * 1024,
) -> list[str]:
    return [
        "systemd-run",
        "--user",
        "--scope",
        "-p",
        f"MemoryMax={memory_max_bytes}",
        "-p",
        "MemorySwapMax=0",
        "--",
        *inner_argv,
    ]


def _run_direct_cgroupfs_v2(inner_argv: list[str], memory_max_bytes: int) -> dict[str, Any] | None:
    cg_root = Path("/sys/fs/cgroup")
    if not (cg_root / "cgroup.controllers").is_file() or not os.access(cg_root, os.W_OK):
        return None
    cg_dir = cg_root / f"athena_c1_faf_{os.getpid()}_{secrets.token_hex(4)}"
    try:
        cg_dir.mkdir(parents=False, exist_ok=False)
        (cg_dir / "memory.max").write_text(f"{memory_max_bytes}\n", encoding="ascii")
        swap_max = cg_dir / "memory.swap.max"
        if swap_max.exists():
            swap_max.write_text("0\n", encoding="ascii")
        script = f'echo $$ > "{cg_dir / "cgroup.procs"}" && exec "$@"'
        cmd = ["sh", "-ec", script, "athena-cgv2", *inner_argv]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=90.0, check=False)
        return {
            "status": "PASS" if res.returncode == 0 else "FAF_ABORT",
            "driver": "cgroupfs_v2_direct",
            "exit_code": res.returncode,
            "faf": 0 if res.returncode == 0 else 1,
            "memory_max_bytes": memory_max_bytes,
            "planned_argv": build_linux_cgroup_v2_faf_argv(inner_argv, memory_max_bytes),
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
    memory_max_bytes: int = 256 * 1024 * 1024,
) -> dict[str, Any]:
    planned_argv = build_linux_cgroup_v2_faf_argv(inner_argv, memory_max_bytes)
    if platform.system() != "Linux" or not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
        return {
            "status": LINUX_GATE_NOT_RUN,
            "host_os": platform.system(),
            "memory_max_bytes": memory_max_bytes,
            "planned_argv": planned_argv,
        }
    if shutil.which("systemd-run") is not None:
        probe = subprocess.run(
            build_linux_cgroup_v2_faf_argv(["true"], memory_max_bytes),
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        if probe.returncode == 0:
            res = subprocess.run(planned_argv, capture_output=True, text=True, timeout=90.0, check=False)
            return {
                "status": "PASS" if res.returncode == 0 else "FAF_ABORT",
                "driver": "systemd-run",
                "exit_code": res.returncode,
                "faf": 0 if res.returncode == 0 else 1,
                "memory_max_bytes": memory_max_bytes,
                "planned_argv": planned_argv,
            }
    direct = _run_direct_cgroupfs_v2(inner_argv, memory_max_bytes)
    if direct is not None:
        return direct
    return {
        "status": LINUX_GATE_NOT_RUN,
        "host_os": "Linux (no user systemd-run bus or writable cgroupfs v2)",
        "memory_max_bytes": memory_max_bytes,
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
            probe_out["linux_cgroup_v2_256mib_faf_gate"] = run_linux_cgroup_v2_faf_gate(
                [str(sp_bin), str(c1_inp)]
            )
    return probe_out


def run_suite_c2(*, arrivals_per_family: int = 100_000) -> dict[str, Any]:
    with running_h2_torture_origin() as banner:
        return invoke_service_probe_v5(
            {
                "suite": "C2",
                "origin_addr": banner["listening_addr"],
                "ca_pem_path": banner["ca_pem_path"],
                "params": {"arrivals_per_family": arrivals_per_family},
            }
        )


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


def run_suite_c4() -> dict[str, Any]:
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


def build_linux_netns_netem_argv(
    inner_argv: list[str],
    *,
    delay_ms: int = 40,
    jitter_ms: int = 10,
    loss_pct: float = 1.0,
) -> list[str]:
    script = (
        f"ip link set lo up && "
        f"tc qdisc add dev lo root netem delay {delay_ms}ms {jitter_ms}ms loss {loss_pct}% && "
        f'exec "$@"'
    )
    return ["unshare", "-rn", "sh", "-ec", script, "athena-netem", *inner_argv]


def run_linux_netns_netem_gate(inner_argv: list[str]) -> dict[str, Any]:
    planned_argv = build_linux_netns_netem_argv(inner_argv)
    if platform.system() != "Linux":
        return {
            "status": LINUX_GATE_NOT_RUN,
            "host_os": platform.system(),
            "planned_argv": planned_argv,
        }
    if shutil.which("unshare") is None or shutil.which("tc") is None or shutil.which("ip") is None:
        return {
            "status": LINUX_GATE_NOT_RUN,
            "host_os": "Linux (missing unshare/tc/ip)",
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
            "host_os": f"Linux ({probe.stderr.strip()[:120]})",
            "planned_argv": planned_argv,
        }
    res = subprocess.run(planned_argv, capture_output=True, text=True, timeout=90.0, check=False)
    return {
        "status": "PASS" if res.returncode == 0 else "FAIL",
        "exit_code": res.returncode,
        "planned_argv": planned_argv,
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
    probe_out["linux_netns_netem_gate"] = run_linux_netns_netem_gate(
        [sys.executable, "-B", str(Path(__file__).resolve()), "--internal-c5-netns-worker"]
    )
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


def run_suite_c6(*, crawldiag_dir: Path = CRAWLDIAGNOSTICS_DIR, bandit_steps: int = 20_000) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="athena-c6-corpus-") as tmp:
        jsonl_path = Path(tmp) / "c6_corpus.jsonl"
        manifest = build_c6_corpus_jsonl(jsonl_path, crawldiag_dir=crawldiag_dir)
        with running_h2_torture_origin() as banner:
            out = invoke_service_probe_v5(
                {
                    "suite": "C6",
                    "origin_addr": banner["listening_addr"],
                    "ca_pem_path": banner["ca_pem_path"],
                    "params": {
                        "corpus_jsonl_path": str(jsonl_path),
                        "bandit_steps": bandit_steps,
                    },
                },
                timeout_s=180.0,
            )
    out["warc_intake_manifest"] = manifest
    return out


def run_suite_c7(
    *,
    concurrency_levels: tuple[int, ...] = (1, 8, 32, 64, 128, 256),
) -> dict[str, Any]:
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

        def _one_call(req_id: str) -> tuple[int, bool, bool, float]:
            msg = mcp_driver._request(
                "tools/call",
                req_id,
                {"name": tool_name, "arguments": {"fixture_case": "short"}},
            )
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
            t0 = time.perf_counter()
            lats: list[float] = []
            http_200 = 0
            admitted = 0
            saturated = 0
            errors = 0
            with ThreadPoolExecutor(max_workers=min(conc, 64)) as pool:
                futs = [pool.submit(_one_call, f"c7-{conc}-{i}") for i in range(conc)]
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
            wall_s = max(time.perf_counter() - t0, 1e-6)
            lats.sort()
            sweep_rows.append({
                "concurrency": conc,
                "http_200": http_200,
                "admitted_success": admitted,
                "admission_saturated": saturated,
                "errors": errors,
                "throughput_rps": conc / wall_s,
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
    return {
        "protocol": V5_PROTOCOL,
        "suite": "C7",
        "max_inflight_configured": 8,
        "concurrency_sweep": sweep_rows,
        "cancellation_disconnect": disconnect_controls[0],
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
                    "p_cores": 4,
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
) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    for sid in suites:
        runner = SUITE_RUNNERS.get(sid)
        if runner is None:
            raise ValueError(f"unknown suite ID: {sid}")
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
    parser.add_argument("--internal-c5-netns-worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.internal_c5_netns_worker:
        c5_out = _run_c5_inner_worker()
        if not c5_out["tarpit_recovery"]["aborted_on_deadline"]:
            return 1
        if c5_out["ssrf_dual_stack_matrix"]["unexpected_private_or_special_admissions"] != 0:
            return 1
        print(json.dumps(c5_out, separators=(",", ":")))
        return 0
    selected = tuple(args.suite) if args.suite else tuple(SUITE_RUNNERS.keys())
    results = run_all_suites_v5(suites=selected, jsonl_out=args.jsonl_out)
    print(json.dumps({"protocol": V5_PROTOCOL, "suites": results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())