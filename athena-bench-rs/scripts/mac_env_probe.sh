#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_PATH="${1:-$REPO_ROOT/results/athena-cloudbench-v6/mac_env_receipt.json}"
mkdir -p "$(dirname "$OUT_PATH")"

python3 - "$REPO_ROOT" "$OUT_PATH" <<'PY'
import datetime
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

repo_root = Path(sys.argv[1])
out_path = Path(sys.argv[2])

def run_cmd(cmd, cwd=None):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=30)
        return {
            "ok": p.returncode == 0,
            "returncode": p.returncode,
            "stdout": p.stdout.strip(),
            "stderr": p.stderr.strip(),
        }
    except Exception as e:
        return {"ok": False, "returncode": -1, "stdout": "", "stderr": str(e)}

pinned_1991_bin = Path.home() / ".rustup" / "toolchains" / "1.99.1-aarch64-apple-darwin" / "bin"

tools = {
    "rustc_homebrew": ["rustc", "--version"],
    "cargo_homebrew": ["cargo", "--version"],
    "rustfmt_homebrew": ["cargo", "fmt", "--version"],
    "clippy_homebrew": ["cargo", "clippy", "--version"],
    "rustc_pinned_1_99_1": [str(pinned_1991_bin / "rustc"), "--version"],
    "cargo_pinned_1_99_1": [str(pinned_1991_bin / "cargo"), "--version"],
    "rustfmt_pinned_1_99_1": [str(pinned_1991_bin / "cargo-fmt"), "--version"],
    "clippy_pinned_1_99_1": [str(pinned_1991_bin / "cargo-clippy"), "--version"],
    "duckdb": ["duckdb", "--version"],
    "hyperfine": ["hyperfine", "--version"],
    "cargo_audit": ["cargo", "audit", "--version"],
    "cargo_llvm_cov": ["cargo", "llvm-cov", "--version"],
    "cargo_fuzz": ["cargo", "fuzz", "--version"],
    "cargo_mutants": ["cargo", "mutants", "--version"],
    "cargo_nextest": ["cargo", "nextest", "--version"],
    "cargo_deny": ["cargo", "deny", "--version"],
    "sccache": ["sccache", "--version"],
    "orb": ["orb", "version"],
    "docker": ["docker", "--version"],
    "python3": ["python3", "--version"],
    "node": ["node", "--version"],
}

tool_results = {}
for name, cmd in tools.items():
    res = run_cmd(cmd)
    exe = cmd[0]
    resolved = shutil.which(exe) if not os.path.isabs(exe) else (exe if os.path.exists(exe) else None)
    first_line = res["stdout"].splitlines()[0] if res["stdout"] else ""
    tool_results[name] = {
        "available": res["ok"],
        "path": resolved,
        "version": first_line,
        "raw_stdout": res["stdout"],
        "stderr": res["stderr"] if not res["ok"] else "",
    }

git_head = run_cmd(["git", "rev-parse", "HEAD"], cwd=repo_root)["stdout"]
git_branch = run_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_root)["stdout"]
src_diff = run_cmd(
    [
        "git", "diff",
        "61a9cad911a05cdaf593db87ddbfdf2161d37481..HEAD",
        "--exit-code", "--", "src/", "results/core-research-cloud-024/",
    ],
    cwd=repo_root,
)

sysctl_brand = run_cmd(["sysctl", "-n", "machdep.cpu.brand_string"])["stdout"]
sysctl_ncpu = run_cmd(["sysctl", "-n", "hw.ncpu"])["stdout"]
sysctl_mem = run_cmd(["sysctl", "-n", "hw.memsize"])["stdout"]
df_root = run_cmd(["df", "-k", str(Path.home())])["stdout"]

receipt = {
    "schema_version": "athena_mac_env_receipt_v6_1",
    "probed_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "plane_id": "plane1_mac_m1pro",
    "epistemic_tag": "[MEASURE]",
    "host": {
        "hostname": platform.node(),
        "os": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "host_arch": platform.machine(),
        "cpu_brand": sysctl_brand,
        "logical_cpus": int(sysctl_ncpu) if sysctl_ncpu.isdigit() else None,
        "memory_bytes": int(sysctl_mem) if sysctl_mem.isdigit() else None,
        "disk_df_k": df_root,
    },
    "git": {
        "worktree": str(repo_root),
        "branch": git_branch,
        "head_sha": git_head,
        "phase_a_baseline_sha": "61a9cad911a05cdaf593db87ddbfdf2161d37481",
        "phase_a_src_and_results_immutable": src_diff["ok"],
    },
    "tools": tool_results,
    "required_v6_tools_all_present": all(
        tool_results[k]["available"]
        for k in (
            "rustc_homebrew",
            "rustc_pinned_1_99_1",
            "duckdb",
            "hyperfine",
            "cargo_audit",
            "cargo_llvm_cov",
            "cargo_fuzz",
            "cargo_mutants",
            "cargo_nextest",
            "cargo_deny",
        )
    ),
}

out_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"Wrote {out_path} (required_v6_tools_all_present={receipt['required_v6_tools_all_present']})")
if not receipt["required_v6_tools_all_present"]:
    sys.exit(2)
PY
