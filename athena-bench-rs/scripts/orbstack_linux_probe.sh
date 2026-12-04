#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_PATH="${1:-$REPO_ROOT/results/athena-cloudbench-v6/orbstack_probe_receipt.json}"
IMAGE="${ATHENA_ORBSTACK_PROBE_IMAGE:-alpine:latest}"
mkdir -p "$(dirname "$OUT_PATH")"

orb start >/dev/null 2>&1 || true

python3 - "$REPO_ROOT" "$OUT_PATH" "$IMAGE" <<'PY'
import datetime
import json
import subprocess
import sys
from pathlib import Path

repo_root = Path(sys.argv[1])
out_path = Path(sys.argv[2])
image = sys.argv[3]

def run_cmd(cmd, cwd=None, timeout=90):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return {
            "ok": p.returncode == 0,
            "returncode": p.returncode,
            "stdout": p.stdout.strip(),
            "stderr": p.stderr.strip(),
        }
    except Exception as e:
        return {"ok": False, "returncode": -1, "stdout": "", "stderr": str(e)}

orb_status = run_cmd(["orb", "status"])
orb_version = run_cmd(["orb", "version"])
orb_machines = run_cmd(["orb", "list", "--format", "json"])
docker_info = run_cmd(["docker", "info", "--format", "{{json .}}"])

inner_script = r"""
set -u
echo "UNAME=$(uname -a)"
echo "ARCH=$(uname -m)"
echo "KERNEL_RELEASE=$(uname -r)"
echo "CGROUP_MOUNT=$(grep -m1 cgroup /proc/self/mountinfo || true)"
echo "CGROUP_CONTROLLERS=$(cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null || true)"
echo "CGROUP_MEMORY_MAX=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || true)"
echo "CGROUP_MEMORY_CURRENT=$(cat /sys/fs/cgroup/memory.current 2>/dev/null || true)"
echo "CGROUP_MEMORY_PEAK=$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || true)"
echo "CGROUP_MEMORY_EVENTS_PRESENT=$([ -r /sys/fs/cgroup/memory.events ] && echo true || echo false)"
echo "CGROUP_MEMORY_PRESSURE_PRESENT=$([ -r /sys/fs/cgroup/memory.pressure ] && echo true || echo false)"
echo "PROC_PSI_MEMORY_PRESENT=$([ -r /proc/pressure/memory ] && echo true || echo false)"
echo "PROC_PSI_CPU_PRESENT=$([ -r /proc/pressure/cpu ] && echo true || echo false)"
echo "PROC_PSI_IO_PRESENT=$([ -r /proc/pressure/io ] && echo true || echo false)"
echo "CFG_PSI=$(zcat /proc/config.gz 2>/dev/null | grep -E '^#? ?CONFIG_PSI(=| )' | head -n 1 || true)"
echo "CFG_MEMCG=$(zcat /proc/config.gz 2>/dev/null | grep -E '^#? ?CONFIG_MEMCG(=| )' | head -n 1 || true)"
echo "CFG_NETEM=$(zcat /proc/config.gz 2>/dev/null | grep -E '^#? ?CONFIG_NET_SCH_NETEM(=| )' | head -n 1 || true)"
echo "CFG_PERF_EVENTS=$(zcat /proc/config.gz 2>/dev/null | grep -E '^#? ?CONFIG_PERF_EVENTS(=| )' | head -n 1 || true)"
echo "CFG_HW_PERF_EVENTS=$(zcat /proc/config.gz 2>/dev/null | grep -E '^#? ?CONFIG_HW_PERF_EVENTS(=| )' | head -n 1 || true)"
echo "CFG_ARM_PMU=$(zcat /proc/config.gz 2>/dev/null | grep -E '^#? ?CONFIG_ARM_PMU(=| )' | head -n 1 || true)"
echo "PERF_EVENT_PARANOID=$(cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null || true)"
echo "PERF_PMU_DEVICES=$(ls /sys/bus/event_source/devices 2>/dev/null | tr '\n' ' ' | sed 's/ *$//')"

apk add --no-cache -q iproute2 perf >/dev/null 2>&1 || true

TC_VER="$(tc -V 2>&1 || true)"
echo "TC_VERSION=$TC_VER"
if TC_ERR="$(tc qdisc add dev lo root netem delay 10ms 2>&1)"; then
    TC_SHOW="$(tc qdisc show dev lo 2>&1 | tr '\n' '; ')"
    tc qdisc del dev lo root >/dev/null 2>&1 || true
    echo "TC_NETEM_OK=true"
    echo "TC_NETEM_DETAIL=$TC_SHOW"
else
    echo "TC_NETEM_OK=false"
    echo "TC_NETEM_DETAIL=$TC_ERR"
fi
echo "SCH_NETEM_MODULE=$(grep -m1 sch_netem /proc/modules 2>/dev/null || true)"

PERF_VER="$(perf --version 2>&1 || true)"
echo "PERF_VERSION=$PERF_VER"
PERF_SW_OUT="$(perf stat -e task-clock -- true 2>&1 || true)"
if echo "$PERF_SW_OUT" | grep -q "task-clock"; then
    if echo "$PERF_SW_OUT" | grep -qiE "No permission|not supported|No supported events"; then
        echo "PERF_SW_EVENT_OK=false"
    else
        echo "PERF_SW_EVENT_OK=true"
    fi
else
    echo "PERF_SW_EVENT_OK=false"
fi
echo "PERF_SW_DETAIL=$(echo "$PERF_SW_OUT" | tr '\n' ' ' | sed 's/  */ /g')"

PERF_HW_OUT="$(perf stat -e cycles,instructions -- true 2>&1 || true)"
if echo "$PERF_HW_OUT" | grep -qiE "not supported|No supported events|No permission"; then
    echo "PERF_HW_PMU_OK=false"
else
    echo "PERF_HW_PMU_OK=true"
fi
echo "PERF_HW_DETAIL=$(echo "$PERF_HW_OUT" | tr '\n' ' ' | sed 's/  */ /g')"
"""

probe_res = run_cmd([
    "docker", "run", "--rm",
    "--memory=128m",
    "--cap-add=NET_ADMIN",
    "--cap-add=PERFMON",
    image, "sh", "-c", inner_script,
])

kv = {}
for line in probe_res["stdout"].splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        kv[k.strip()] = v.strip()

git_head = run_cmd(["git", "rev-parse", "HEAD"], cwd=repo_root)["stdout"]
docker_meta = {}
if docker_info["ok"]:
    try:
        di = json.loads(docker_info["stdout"])
        docker_meta = {
            "server_version": di.get("ServerVersion"),
            "os_type": di.get("OSType"),
            "architecture": di.get("Architecture"),
            "cgroup_driver": di.get("CgroupDriver"),
            "cgroup_version": di.get("CgroupVersion"),
            "ncpu": di.get("NCPU"),
            "mem_total": di.get("MemTotal"),
            "kernel_version": di.get("KernelVersion"),
        }
    except Exception:
        docker_meta = {"raw": docker_info["stdout"]}

controllers = [c for c in kv.get("CGROUP_CONTROLLERS", "").split() if c]
pmu_devices = [d for d in kv.get("PERF_PMU_DEVICES", "").split() if d]
mem_max_str = kv.get("CGROUP_MEMORY_MAX", "")
mem_max_bytes = int(mem_max_str) if mem_max_str.isdigit() else None

receipt = {
    "schema_version": "athena_orbstack_probe_receipt_v6_1",
    "probed_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "plane_id": "plane1_orbstack_linux_arm64",
    "epistemic_tag": "[MEASURE]",
    "git_sha": git_head,
    "orbstack": {
        "status": orb_status["stdout"],
        "version": orb_version["stdout"],
        "linux_machines_json": json.loads(orb_machines["stdout"]) if orb_machines["ok"] and orb_machines["stdout"].startswith("[") else [],
        "docker_engine": docker_meta,
    },
    "container_probe": {
        "image": image,
        "caps": ["NET_ADMIN", "PERFMON"],
        "memory_cap_flag": "128m",
        "exit_ok": probe_res["ok"],
        "uname": kv.get("UNAME", ""),
        "host_arch": kv.get("ARCH", ""),
        "kernel_release": kv.get("KERNEL_RELEASE", ""),
    },
    "capabilities": {
        "cgroups_v2": {
            "available": ("cgroup2" in kv.get("CGROUP_MOUNT", "")) and ("memory" in controllers),
            "mount_line": kv.get("CGROUP_MOUNT", ""),
            "controllers": controllers,
            "memory_max_128m_bytes": mem_max_bytes,
            "memory_max_enforced_128mib": mem_max_bytes == 134217728,
            "memory_peak_readable": kv.get("CGROUP_MEMORY_PEAK", "").isdigit(),
            "memory_events_readable": kv.get("CGROUP_MEMORY_EVENTS_PRESENT") == "true",
            "kernel_config_memcg": kv.get("CFG_MEMCG", ""),
        },
        "psi_memory_pressure": {
            "available": kv.get("CGROUP_MEMORY_PRESSURE_PRESENT") == "true" or kv.get("PROC_PSI_MEMORY_PRESENT") == "true",
            "cgroup_memory_pressure_present": kv.get("CGROUP_MEMORY_PRESSURE_PRESENT") == "true",
            "proc_pressure_memory_present": kv.get("PROC_PSI_MEMORY_PRESENT") == "true",
            "proc_pressure_cpu_present": kv.get("PROC_PSI_CPU_PRESENT") == "true",
            "proc_pressure_io_present": kv.get("PROC_PSI_IO_PRESENT") == "true",
            "kernel_config_psi": kv.get("CFG_PSI", ""),
            "note": "OrbStack kernel does not compile CONFIG_PSI; use cgroups v2 memory.max/memory.peak/memory.events locally and measure PSI on Plane 3 GCP Linux."
            if kv.get("PROC_PSI_MEMORY_PRESENT") != "true"
            else "PSI available in OrbStack kernel.",
        },
        "tc_netem": {
            "available": kv.get("TC_NETEM_OK") == "true",
            "tc_version": kv.get("TC_VERSION", ""),
            "kernel_config_net_sch_netem": kv.get("CFG_NETEM", ""),
            "loaded_module": kv.get("SCH_NETEM_MODULE", ""),
            "probe_detail": kv.get("TC_NETEM_DETAIL", ""),
        },
        "linux_perf": {
            "perf_version": kv.get("PERF_VERSION", ""),
            "perf_event_paranoid": kv.get("PERF_EVENT_PARANOID", ""),
            "event_source_devices": pmu_devices,
            "kernel_config_perf_events": kv.get("CFG_PERF_EVENTS", ""),
            "kernel_config_hw_perf_events": kv.get("CFG_HW_PERF_EVENTS", ""),
            "kernel_config_arm_pmu": kv.get("CFG_ARM_PMU", ""),
            "software_events_available": kv.get("PERF_SW_EVENT_OK") == "true",
            "software_event_detail": kv.get("PERF_SW_DETAIL", ""),
            "hardware_pmu_available": kv.get("PERF_HW_PMU_OK") == "true",
            "hardware_pmu_detail": kv.get("PERF_HW_DETAIL", ""),
        },
    },
}

out_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"Wrote {out_path}")
PY
