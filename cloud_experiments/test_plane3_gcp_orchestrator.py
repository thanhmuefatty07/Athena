"""Unit & failure-injection tests for cloud_experiments/plane3_gcp_orchestrator.py."""

from __future__ import annotations

import hashlib
import contextlib
import io
import json
import math
import os
from pathlib import Path
import subprocess
import shutil
import tempfile
import ast
import importlib.util
import re
import sys
import unittest
from contextlib import redirect_stdout

from cloud_experiments import plane3_gcp_orchestrator as p3


def _write_verified_bundle(target_dir: Path, files: dict[str, bytes]) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    for rel, data in sorted(files.items()):
        dest = target_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        lines.append(f"{digest}  {rel}")
    (target_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _make_parquet_bytes(table_name: str, *, string_encoded: bool = True) -> bytes:
    import io
    import pyarrow as pa
    import pyarrow.parquet as pq

    if table_name == "runs_v5":
        tbl = pa.table({
            "run_id": pa.array(["r1"], type=pa.string()),
            "recorded_at": pa.array(["2026-11-25T10:00:00Z"], type=pa.string())
            if string_encoded
            else pa.array([pa.scalar("2026-11-25T10:00:00Z").cast(pa.timestamp("us", tz="UTC"))], type=pa.timestamp("us", tz="UTC")),
            "plane": pa.array(["plane3"], type=pa.string()),
            "host_arch": pa.array(["x86_64"], type=pa.string()),
            "git_commit": pa.array(["a1b2cea"], type=pa.string()),
            "track": pa.array(["plane3"], type=pa.string()),
            "mode": pa.array(["mode_a_cpu"], type=pa.string()),
            "split": pa.array(["confirm"], type=pa.string()),
            "seed": pa.array([42], type=pa.int64()),
            "config_json": pa.array(['{"wave":"W3"}'], type=pa.string() if string_encoded else pa.json_()),
        })
    elif table_name == "macroblock_timings_v5":
        tbl = pa.table({
            "run_id": pa.array(["r1"], type=pa.string()),
            "recorded_at": pa.array(["2026-11-25T10:01:00Z"], type=pa.string())
            if string_encoded
            else pa.array([pa.scalar("2026-11-25T10:01:00Z").cast(pa.timestamp("us", tz="UTC"))], type=pa.timestamp("us", tz="UTC")),
            "plane": pa.array(["plane3"], type=pa.string()),
            "mode": pa.array(["mode_a_cpu"], type=pa.string()),
            "cohort_id": pa.array(["c1"], type=pa.string()),
            "block_idx": pa.array([0], type=pa.int64()),
            "block_order": pa.array(["ABBA"], type=pa.string()),
            "is_warmup": pa.array([0], type=pa.int64()) if string_encoded else pa.array([False], type=pa.bool_()),
            "baseline_id": pa.array(["legacy"], type=pa.string()),
            "candidate_id": pa.array(["breakthrough"], type=pa.string()),
            "metric_id": pa.array(["cpu_us"], type=pa.string()),
            "baseline_val": pa.array([10.0], type=pa.float64()),
            "candidate_val": pa.array([5.0], type=pa.float64()),
            "regret_delta": pa.array([-5.0], type=pa.float64()),
        })
    else:
        tbl = pa.table({
            "run_id": pa.array(["r1"], type=pa.string()),
            "recorded_at": pa.array(["2026-11-25T10:02:00Z"], type=pa.string())
            if string_encoded
            else pa.array([pa.scalar("2026-11-25T10:02:00Z").cast(pa.timestamp("us", tz="UTC"))], type=pa.timestamp("us", tz="UTC")),
            "plane": pa.array(["plane3"], type=pa.string()),
            "contender_id": pa.array(["breakthrough"], type=pa.string()),
            "corpus": pa.array(["w5_cdm"], type=pa.string()),
            "split": pa.array(["confirm"], type=pa.string()),
            "doc_id": pa.array(["f001"], type=pa.string()),
            "psu_id": pa.array(["p001"], type=pa.string()),
            "script_family": pa.array(["math"], type=pa.string()),
            "metric_id": pa.array(["visual_cdm_f1"], type=pa.string()),
            "numerator": pa.array([1.0], type=pa.float64()),
            "denominator": pa.array([1.0], type=pa.float64()),
            "value": pa.array([1.0], type=pa.float64()),
            "tokens_o200k": pa.array([12], type=pa.int64()),
            "bytes_out": pa.array([64], type=pa.int64()),
            "status": pa.array(["OK"], type=pa.string()),
        })
    buf = io.BytesIO()
    pq.write_table(tbl, buf, compression="zstd")
    return buf.getvalue()


class Plane3QuotaAndSpecTests(unittest.TestCase):
    def test_default_wave_plans_fit_live_quotas_and_specs(self) -> None:
        plans = p3.build_default_wave_plans("v5-test-01", zone="us-central1-a")
        self.assertEqual(set(plans.keys()), {"W1", "W2", "W3", "W4", "W5", "W6"})
        self.assertEqual(plans["W2"].vms[0].zone, p3.DEFAULT_C4A_ZONE)
        self.assertEqual(next(vm for vm in plans["W4"].vms if vm.role == "sut").zone, p3.DEFAULT_C4A_ZONE)

        # W1: c4-standard-24-lssd (24/32 vCPU, 24/24 C4)
        q1 = p3.validate_wave_quotas(plans["W1"])
        self.assertEqual(q1["total_vcpus"], 24)
        self.assertEqual(q1["c4_vcpus"], 24)
        self.assertLessEqual(q1["total_hdb_gb"], 500)
        cmd_w1 = p3.build_vm_create_command(plans["W1"].vms[0])
        self.assertIn("--machine-type=c4-standard-24-lssd", cmd_w1)
        self.assertIn("--image-family=debian-13", cmd_w1)
        self.assertIn("--performance-monitoring-unit=standard", cmd_w1)
        self.assertIn("--threads-per-core=1", cmd_w1)
        self.assertIn("--turbo-mode=ALL_CORE_MAX", cmd_w1)
        self.assertIn("--boot-disk-type=hyperdisk-balanced", cmd_w1)
        self.assertIn("--no-service-account", cmd_w1)
        self.assertIn("--no-scopes", cmd_w1)
        self.assertIn("--no-address", cmd_w1)
        self.assertIn("--instance-termination-action=DELETE", cmd_w1)
        self.assertFalse(any(a.startswith("--local-ssd") for a in cmd_w1))
        self.assertFalse(any("preemptible" in a or "SPOT" in a for a in cmd_w1))

        # W2: c4a-standard-16-lssd ARM64 mirror (MUST omit --threads-per-core & --turbo-mode)
        q2 = p3.validate_wave_quotas(plans["W2"])
        self.assertEqual(q2["total_vcpus"], 16)
        self.assertEqual(q2["c4a_vcpus"], 16)
        cmd_w2 = p3.build_vm_create_command(plans["W2"].vms[0])
        self.assertIn("--machine-type=c4a-standard-16-lssd", cmd_w2)
        self.assertIn("--image-family=debian-13-arm64", cmd_w2)
        self.assertIn("--performance-monitoring-unit=standard", cmd_w2)
        self.assertIn("--boot-disk-type=hyperdisk-balanced", cmd_w2)
        self.assertFalse(any(a.startswith("--threads-per-core") for a in cmd_w2))
        self.assertFalse(any(a.startswith("--turbo-mode") for a in cmd_w2))
        self.assertFalse(any(a.startswith("--local-ssd") for a in cmd_w2))

        # W3 & W4: 2-VM VPC separated (32/32 vCPU, 200/500 GB HDB)
        for wid, expected_sut_type in (("W3", "c4-standard-16-lssd"), ("W4", "c4a-standard-16-lssd")):
            q = p3.validate_wave_quotas(plans[wid])
            self.assertEqual(q["total_vcpus"], 32)
            self.assertEqual(q["n4_vcpus"], 16)
            self.assertEqual(q["total_hdb_gb"], 200)
            self.assertTrue(plans[wid].requires_two_vm_vpc)
            roles = {vm.role: vm for vm in plans[wid].vms}
            self.assertEqual(roles["loadgen"].machine_type, "n4-standard-16")
            self.assertEqual(roles["sut"].machine_type, expected_sut_type)
            self.assertIn(p3.LOADGEN_TAG, roles["loadgen"].tags)
            self.assertIn(p3.SUT_TAG, roles["sut"].tags)

        # W5: n4-standard-16 Visual CDM (120 formulas, 0% NOT_RUN)
        q5 = p3.validate_wave_quotas(plans["W5"])
        self.assertEqual(q5["total_vcpus"], 16)
        self.assertEqual(plans["W5"].cdm_formula_count, 120)

        # W6: c4-standard-16-lssd Linux hardening + C9 verification
        q6 = p3.validate_wave_quotas(plans["W6"])
        self.assertEqual(q6["total_vcpus"], 16)
        self.assertEqual(q6["c4_vcpus"], 16)
        self.assertEqual(plans["W6"].vms[0].machine_type, "c4-standard-16-lssd")

    def test_spec_validation_rejects_illegal_configurations(self) -> None:
        base_c4a = p3.VmSpec(
            name="athena-bad-c4a",
            role="sut",
            machine_type="c4a-standard-16-lssd",
            image_family="debian-13-arm64",
            performance_monitoring_unit="standard",
        )
        p3.validate_vm_spec(base_c4a)

        # C4A MUST omit --threads-per-core and --turbo-mode
        with self.assertRaises(p3.SpecValidationError):
            p3.validate_vm_spec(p3.VmSpec(**{**base_c4a.__dict__, "threads_per_core": 1}))
        with self.assertRaises(p3.SpecValidationError):
            p3.validate_vm_spec(p3.VmSpec(**{**base_c4a.__dict__, "turbo_mode": "ALL_CORE_MAX"}))
        # -lssd MUST never pass --local-ssd
        with self.assertRaises(p3.SpecValidationError):
            p3.validate_vm_spec(p3.VmSpec(**{**base_c4a.__dict__, "explicit_local_ssd_count": 1}))
        # Security hygiene violations
        with self.assertRaises(p3.SpecValidationError):
            p3.validate_vm_spec(p3.VmSpec(**{**base_c4a.__dict__, "no_service_account": False}))
        with self.assertRaises(p3.SpecValidationError):
            p3.validate_vm_spec(p3.VmSpec(**{**base_c4a.__dict__, "no_scopes": False}))
        with self.assertRaises(p3.SpecValidationError):
            p3.validate_vm_spec(p3.VmSpec(**{**base_c4a.__dict__, "no_address": False}))
        with self.assertRaises(p3.SpecValidationError):
            p3.validate_vm_spec(p3.VmSpec(**{**base_c4a.__dict__, "provisioning_model": "SPOT"}))
        with self.assertRaises(p3.SpecValidationError):
            p3.validate_vm_spec(p3.VmSpec(**{**base_c4a.__dict__, "instance_termination_action": "STOP"}))
        with self.assertRaises(p3.SpecValidationError):
            p3.validate_vm_spec(p3.VmSpec(**{**base_c4a.__dict__, "boot_disk_type": "pd-standard"}))
        with self.assertRaises(p3.SpecValidationError):
            p3.validate_vm_spec(p3.VmSpec(**{**base_c4a.__dict__, "tags": (p3.SUT_TAG,)}))
        with self.assertRaises(p3.SpecValidationError):
            p3.build_vm_create_command(base_c4a, project_id="wrong-project")

    def test_quota_validator_blocks_vcpu_and_hdb_overruns(self) -> None:
        # 24 + 16 = 40 vCPU > 32 CPUS_ALL_REGIONS
        vm1 = p3.VmSpec(
            name="athena-q-c4-24",
            role="sut",
            machine_type="c4-standard-24-lssd",
            image_family="debian-13",
            performance_monitoring_unit="standard",
            threads_per_core=1,
            turbo_mode="ALL_CORE_MAX",
        )
        vm2 = p3.VmSpec(
            name="athena-q-n4-16",
            role="loadgen",
            machine_type="n4-standard-16",
            image_family="debian-13",
            tags=(p3.IAP_SSH_TAG, p3.LOADGEN_TAG),
        )
        over_vcpu_wave = p3.WavePlan(
            wave_id="W_BAD",
            title="Over vCPU",
            description="",
            vms=(vm1, vm2),
            workloads=("x",),
            estimated_hours=1.0,
            remote_scripts={"sut": "", "loadgen": ""},
            requires_two_vm_vpc=True,
        )
        with self.assertRaises(p3.QuotaViolationError):
            p3.validate_wave_quotas(over_vcpu_wave)

        # 300 + 250 = 550 GB > 500 GB HDB
        vm3 = p3.VmSpec(
            name="athena-q-lg-big",
            role="loadgen",
            machine_type="n4-standard-16",
            boot_disk_gb=300,
            tags=(p3.IAP_SSH_TAG, p3.LOADGEN_TAG),
        )
        vm4 = p3.VmSpec(
            name="athena-q-sut-big",
            role="sut",
            machine_type="c4a-standard-16-lssd",
            boot_disk_gb=250,
            image_family="debian-13-arm64",
            performance_monitoring_unit="standard",
            tags=(p3.IAP_SSH_TAG, p3.SUT_TAG),
        )
        over_hdb_wave = p3.WavePlan(
            wave_id="W_HDB",
            title="Over HDB",
            description="",
            vms=(vm3, vm4),
            workloads=("x",),
            estimated_hours=1.0,
            remote_scripts={"sut": "", "loadgen": ""},
            requires_two_vm_vpc=True,
        )
        with self.assertRaises(p3.QuotaViolationError):
            p3.validate_wave_quotas(over_hdb_wave)

    def test_remote_scripts_cover_all_wave_requirements(self) -> None:
        plans = p3.build_default_wave_plans("v5-scriptcheck")

        w1_script = plans["W1"].remote_scripts["sut"]
        for needle in (
            "--features research-probes --bin core_probe",
            "--bin mode_a_cpu --bin mode_a_mem --bin mode_b_pool",
            "https://en.wikipedia.org/wiki/HTML",
            "LD_PRELOAD=",
            "perf stat",
            "dTLB-load-misses",
            "iTLB-load-misses",
            "1.99.1",
            "1.100.0",
            "FatLTO+CGU1",
            "llvm-bolt --instrument",
            "x86-64-v3",
            "x86-64-v4",
            "MemorySwapMax=0",
            "128",
            "256",
            "512",
            "glibc",
            "jemalloc",
            "mimalloc",
            "7200",
            "cpu.max",
            "SHA256SUMS.txt",
        ):
            self.assertIn(needle, w1_script, f"Missing {needle!r} in W1 script")

        w2_script = plans["W2"].remote_scripts["sut"]
        for needle in ("neoverse-v2", "+lse", "1.99.1", "1.100.0", "MemorySwapMax=0", "7200", "LD_PRELOAD="):
            self.assertIn(needle, w2_script, f"Missing {needle!r} in W2 script")

        for wid in ("W3", "W4"):
            lg_script = plans[wid].remote_scripts["loadgen"]
            for needle in ("ip -o route get", "ethtool -K", "tso off gso off", "u32 match ip dst", "burst 256kb", "200000", "1000000", "hawkes", "poisson", "512", "gemodel", "tbf", "180ms", "tls13", "dns_saturation", "ip netns", "happy_eyeballs"):
                self.assertIn(needle, lg_script, f"Missing {needle!r} in {wid} loadgen script")

        w5_script = plans["W5"].remote_scripts["cdm"]
        for needle in ("texlive-xetex", "poppler-utils", "200", "Hungarian", "RANSAC", "120", "max_not_run_rate"):
            self.assertIn(needle, w5_script, f"Missing {needle!r} in W5 script")


class AttributionAndWave0Tests(unittest.TestCase):
    def test_gcloud_env_attribution_appends_idempotently(self) -> None:
        env1 = p3.build_gcloud_env({"PATH": "/usr/bin"})
        self.assertEqual(env1["CLOUDSDK_METRICS_ENVIRONMENT"], "datacloud.antigravity")

        env2 = p3.build_gcloud_env({"CLOUDSDK_METRICS_ENVIRONMENT": "existing.tag"})
        self.assertEqual(env2["CLOUDSDK_METRICS_ENVIRONMENT"], "existing.tag datacloud.antigravity")

        env3 = p3.build_gcloud_env(env2)
        self.assertEqual(env3["CLOUDSDK_METRICS_ENVIRONMENT"], "existing.tag datacloud.antigravity")

    def test_bq_label_enforcement_mutating_vs_readonly(self) -> None:
        for sub in ("mk", "load", "query", "update", "cp", "extract"):
            cmd = p3.build_bq_command(sub, ["arg1"])
            self.assertIn("--label", cmd)
            self.assertIn("datacloud:antigravity", cmd)

        for sub in ("ls", "show", "rm", "head", "version", "cancel"):
            cmd = p3.build_bq_command(sub, ["arg1"])
            self.assertNotIn("--label", cmd)
            with self.assertRaises(p3.SpecValidationError):
                p3.build_bq_command(sub, ["--label", "datacloud:antigravity", "arg1"])

    def test_wave0_commands_strict_hygiene(self) -> None:
        cmds = p3.build_wave0_commands()
        for fw_key in ("create_fw_loadgen_to_sut", "create_fw_sut_to_loadgen"):
            fw_cmd = cmds[fw_key]
            self.assertTrue(any(a.startswith("--source-tags=") for a in fw_cmd))
            self.assertTrue(any(a.startswith("--target-tags=") for a in fw_cmd))
            self.assertFalse(any(a.startswith("--source-ranges") for a in fw_cmd))
        self.assertIn("--nat-custom-subnet-ip-ranges=athena-research-us", cmds["create_nat"])
        self.assertIn("--uniform-bucket-level-access", cmds["create_gcs_bucket"])
        self.assertIn("--location=us-central1", cmds["create_gcs_bucket"])
        self.assertIn("--label", cmds["create_bq_dataset"])
        self.assertIn("datacloud:antigravity", cmds["create_bq_dataset"])
        self.assertIn("--data_location=us-central1", cmds["create_bq_dataset"])


class ManifestVerificationTests(unittest.TestCase):
    def test_valid_sha256_manifest_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_verified_bundle(
                root,
                {
                    "raw/w1.json": b'{"ok":true}\n',
                    "parquet/runs_v5.parquet": b"PAR1mockdataPAR1",
                },
            )
            verified = p3.verify_sha256_manifest(root)
            self.assertEqual(len(verified), 2)
            self.assertEqual(
                verified["raw/w1.json"], hashlib.sha256(b'{"ok":true}\n').hexdigest()
            )

    def test_manifest_rejects_corruption_traversal_symlinks_and_empty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_verified_bundle(root, {"raw/data.bin": b"hello"})
            # Corrupt byte
            (root / "raw/data.bin").write_bytes(b"hell0")
            with self.assertRaises(p3.ManifestVerificationError):
                p3.verify_sha256_manifest(root)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "SHA256SUMS.txt").write_text(
                f"{'0' * 64}  ../escape.txt\n", encoding="utf-8"
            )
            with self.assertRaises(p3.ManifestVerificationError):
                p3.verify_sha256_manifest(root)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "target.txt"
            outside.write_bytes(b"secret")
            link = root / "link.txt"
            os.symlink(outside, link)
            digest = hashlib.sha256(b"secret").hexdigest()
            (root / "SHA256SUMS.txt").write_text(f"{digest}  link.txt\n", encoding="utf-8")
            with self.assertRaises(p3.ManifestVerificationError):
                p3.verify_sha256_manifest(root)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "SHA256SUMS.txt").write_text("\n   \n", encoding="utf-8")
            with self.assertRaises(p3.ManifestVerificationError):
                p3.verify_sha256_manifest(root)


class OrchestratorLifecycleTests(unittest.TestCase):
    def test_c4_turbo_mode_fallback_and_non_turbo_error_propagation(self) -> None:
        plans = p3.build_default_wave_plans("v5-turbo")
        w1_vm = plans["W1"].vms[0]
        calls: list[list[str]] = []

        def runner_turbo_reject(cmd, env, timeout_s):
            calls.append(list(cmd))
            self.assertIn("datacloud.antigravity", env.get("CLOUDSDK_METRICS_ENVIRONMENT", ""))
            if any(a.startswith("--turbo-mode=") for a in cmd):
                return p3.CommandResult(
                    1,
                    "",
                    "ERROR: INVALID_ARGUMENT: advancedMachineFeatures.turboMode ALL_CORE_MAX unsupported in zone",
                )
            return p3.CommandResult(0, "CREATED", "")

        orch = p3.Plane3Orchestrator(runner=runner_turbo_reject, sleep_fn=lambda _: None)
        used_fallback, res = orch.provision_vm(w1_vm)
        self.assertTrue(used_fallback)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(len(calls), 2)
        self.assertTrue(any(a == "--turbo-mode=ALL_CORE_MAX" for a in calls[0]))
        self.assertFalse(any(a.startswith("--turbo-mode") for a in calls[1]))

        # Quota error MUST NOT trigger turbo fallback
        quota_calls: list[list[str]] = []

        def runner_quota_err(cmd, env, timeout_s):
            quota_calls.append(list(cmd))
            return p3.CommandResult(1, "", "ERROR: QUOTA_EXCEEDED: CPUS_ALL_REGIONS exceeded")

        orch2 = p3.Plane3Orchestrator(runner=runner_quota_err, sleep_fn=lambda _: None)
        with self.assertRaises(p3.CommandExecutionError):
            orch2.provision_vm(w1_vm)
        self.assertEqual(len(quota_calls), 1)

    def test_end_to_end_w3_two_vm_lifecycle_sha256_gcs_bq_and_zero_orphans(self) -> None:
        plans = p3.build_default_wave_plans("v5-e2e")
        w3 = plans["W3"]
        active_vms: set[str] = set()
        seen_cmds: list[list[str]] = []
        seen_envs: list[dict[str, str]] = []
        clock_val = [1000.0]

        def fake_clock() -> float:
            clock_val[0] += 30.0
            return clock_val[0]

        def fake_runner(cmd, env, timeout_s):
            seen_cmds.append(list(cmd))
            seen_envs.append(dict(env))
            if cmd[:4] == ["gcloud", "compute", "instances", "list"]:
                payload = [{"name": n, "zone": "us-central1-a", "status": "RUNNING"} for n in sorted(active_vms)]
                return p3.CommandResult(0, json.dumps(payload), "")
            if cmd[:4] == ["gcloud", "compute", "instances", "create"]:
                active_vms.add(cmd[4])
                return p3.CommandResult(0, "CREATED", "")
            if cmd[:4] == ["gcloud", "compute", "instances", "delete"]:
                for token in cmd[4:]:
                    if token.startswith("--"):
                        break
                    active_vms.discard(token)
                return p3.CommandResult(0, "DELETED", "")
            if cmd[:4] == ["gcloud", "compute", "instances", "describe"]:
                return p3.CommandResult(0, "10.72.0.42\n", "")
            if cmd[:3] == ["gcloud", "compute", "scp"]:
                # Detect pull from VM:/var/tmp/athena_artifacts/* -> local dest
                src, dst = cmd[-3], cmd[-2]
                if ":/var/tmp/athena_artifacts/*" in src:
                    dest_dir = Path(dst)
                    role = dest_dir.name
                    files = {f"raw/{role}_metrics.json": f'{{"role":"{role}"}}'.encode()}
                    if role == "loadgen":
                        files["parquet/runs_v5.parquet"] = _make_parquet_bytes("runs_v5")
                        files["parquet/macroblock_timings_v5.parquet"] = _make_parquet_bytes("macroblock_timings_v5")
                    _write_verified_bundle(dest_dir, files)
                return p3.CommandResult(0, "", "")
            return p3.CommandResult(0, "OK", "")

        with tempfile.TemporaryDirectory() as td:
            orch = p3.Plane3Orchestrator(
                runner=fake_runner, clock=fake_clock, sleep_fn=lambda _: None
            )
            receipt = orch.run_wave(w3, run_id="v5-e2e", local_work_root=Path(td))
            self.assertEqual(receipt.status, "completed")
            self.assertEqual(len(receipt.vms_requested), 2)
            self.assertEqual(set(receipt.vms_deleted), set(receipt.vms_requested))
            self.assertEqual(receipt.orphan_vms_after_cleanup, [])
            self.assertEqual(active_vms, set())
            self.assertEqual(set(receipt.bq_loaded_tables), {"runs_v5", "macroblock_timings_v5"})
            self.assertTrue(receipt.gcs_uri and receipt.gcs_uri.startswith(p3.GCS_ARCHIVE_BUCKET))
            self.assertGreater(receipt.estimated_cost_usd, 0.0)
            self.assertIn("sut/raw/sut_metrics.json", receipt.verified_artifacts)
            self.assertIn("loadgen/raw/loadgen_metrics.json", receipt.verified_artifacts)

            # Confirm SUT internal IP injected into loadgen SSH command
            lg_ssh = [
                c for c in seen_cmds
                if c[:3] == ["gcloud", "compute", "ssh"] and any("SUT_INTERNAL_IP=10.72.0.42" in a for a in c)
            ]
            self.assertEqual(len(lg_ssh), 1)

            # Confirm every gcloud command had DAK attribution env, and every bq load had --label
            for cmd, env in zip(seen_cmds, seen_envs):
                if cmd[0] == "gcloud":
                    self.assertIn("datacloud.antigravity", env.get("CLOUDSDK_METRICS_ENVIRONMENT", ""))
                if cmd[0] == "bq" and cmd[2] == "load":
                    self.assertIn("--label", cmd)
                    self.assertIn("datacloud:antigravity", cmd)

    def test_failure_paths_still_delete_all_created_vms_and_skip_gcs_bq(self) -> None:
        plans = p3.build_default_wave_plans("v5-fail")
        w3 = plans["W3"]
        active_vms: set[str] = set()
        uploaded = []

        # Case A: VM #2 creation fails -> VM #1 MUST still be deleted!
        def runner_fail_second_vm(cmd, env, timeout_s):
            if cmd[:4] == ["gcloud", "compute", "instances", "list"]:
                return p3.CommandResult(0, json.dumps([{"name": n} for n in active_vms]), "")
            if cmd[:4] == ["gcloud", "compute", "instances", "create"]:
                if len(active_vms) == 0:
                    active_vms.add(cmd[4])
                    return p3.CommandResult(0, "CREATED", "")
                return p3.CommandResult(1, "", "ERROR: ZONE_RESOURCE_POOL_EXHAUSTED")
            if cmd[:4] == ["gcloud", "compute", "instances", "delete"]:
                for token in cmd[4:]:
                    if token.startswith("--"):
                        break
                    active_vms.discard(token)
                return p3.CommandResult(0, "DELETED", "")
            if cmd[:2] == ["gcloud", "storage"]:
                uploaded.append(cmd)
            return p3.CommandResult(0, "OK", "")

        with tempfile.TemporaryDirectory() as td:
            orch = p3.Plane3Orchestrator(runner=runner_fail_second_vm, sleep_fn=lambda _: None)
            with self.assertRaises(p3.CommandExecutionError):
                orch.run_wave(w3, run_id="v5-fail", local_work_root=Path(td))
            self.assertEqual(active_vms, set(), "VM #1 leaked when VM #2 failed to create!")
            self.assertEqual(uploaded, [])

        # Case B: Corrupted SHA-256 on pulled artifact -> VMs deleted, NO GCS upload!
        w1 = plans["W1"]

        def runner_corrupt_scp(cmd, env, timeout_s):
            if cmd[:4] == ["gcloud", "compute", "instances", "list"]:
                return p3.CommandResult(0, json.dumps([{"name": n} for n in active_vms]), "")
            if cmd[:4] == ["gcloud", "compute", "instances", "create"]:
                active_vms.add(cmd[4])
                return p3.CommandResult(0, "CREATED", "")
            if cmd[:4] == ["gcloud", "compute", "instances", "delete"]:
                for token in cmd[4:]:
                    if token.startswith("--"):
                        break
                    active_vms.discard(token)
                return p3.CommandResult(0, "DELETED", "")
            if cmd[:3] == ["gcloud", "compute", "scp"] and ":/var/tmp/athena_artifacts/*" in cmd[-3]:
                dest = Path(cmd[-2])
                _write_verified_bundle(dest, {"raw/out.json": b"valid"})
                (dest / "raw/out.json").write_bytes(b"TAMPERED")
                return p3.CommandResult(0, "", "")
            if cmd[:2] == ["gcloud", "storage"]:
                uploaded.append(cmd)
            return p3.CommandResult(0, "OK", "")

        with tempfile.TemporaryDirectory() as td:
            orch = p3.Plane3Orchestrator(runner=runner_corrupt_scp, sleep_fn=lambda _: None)
            with self.assertRaises(p3.ManifestVerificationError):
                orch.run_wave(w1, run_id="v5-fail", local_work_root=Path(td))
            self.assertEqual(active_vms, set(), "VM leaked after SHA-256 verification failure!")
            self.assertEqual(uploaded, [])

        # Case C: Pre-existing active VM blocks wave start (sequential isolation)
        def runner_preexisting(cmd, env, timeout_s):
            if cmd[:4] == ["gcloud", "compute", "instances", "list"]:
                return p3.CommandResult(0, '[{"name":"orphan-prev-vm","status":"RUNNING"}]', "")
            raise AssertionError(f"Should not execute {cmd} when pre-existing VM exists")

        with tempfile.TemporaryDirectory() as td:
            orch = p3.Plane3Orchestrator(runner=runner_preexisting, sleep_fn=lambda _: None)
            with self.assertRaises(p3.QuotaViolationError):
                orch.run_wave(w1, run_id="v5-fail", local_work_root=Path(td))

    def test_wave0_idempotency_and_cli_dry_run(self) -> None:
        calls: list[list[str]] = []

        def runner_all_exist(cmd, env, timeout_s):
            calls.append(list(cmd))
            if cmd[:4] == ["gcloud", "compute", "routers", "list"]:
                return p3.CommandResult(
                    0,
                    json.dumps([{
                        "name": p3.ROUTER_NAME,
                        "network": f"https://www.googleapis.com/compute/v1/projects/{p3.AUTHORIZED_PROJECT_ID}/global/networks/{p3.VPC_NETWORK}",
                        "nats": [{"name": p3.NAT_NAME}],
                    }]),
                    "",
                )
            if cmd[:4] == ["gcloud", "compute", "firewall-rules", "list"]:
                return p3.CommandResult(
                    0,
                    json.dumps([
                        {"name": p3.FIREWALL_LOADGEN_TO_SUT, "sourceTags": [p3.LOADGEN_TAG], "targetTags": [p3.SUT_TAG]},
                        {"name": p3.FIREWALL_SUT_TO_LOADGEN, "sourceTags": [p3.SUT_TAG], "targetTags": [p3.LOADGEN_TAG]},
                    ]),
                    "",
                )
            if cmd[:4] == ["gcloud", "storage", "buckets", "list"]:
                return p3.CommandResult(
                    0,
                    json.dumps([{
                        "name": "athena-bench-evidence-261017",
                        "location": "US-CENTRAL1",
                        "uniform_bucket_level_access": True,
                    }]),
                    "",
                )
            if cmd[0] == "bq" and "show" in cmd and "--label" not in cmd:
                return p3.CommandResult(0, '{"id":"exists","location":"us-central1"}', "")
            raise AssertionError(f"Unexpected create command when Wave-0 already exists: {cmd}")

        orch = p3.Plane3Orchestrator(runner=runner_all_exist)
        report = orch.ensure_wave0_ready()
        self.assertTrue(all(v == "exists" for v in report["actions"].values()))

        # CLI dry-run & print-plan-json
        with tempfile.TemporaryDirectory() as td:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = p3.main(["--run-id", "v5-cli-dry", "--dry-run", "--work-root", td])
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(len(parsed["waves"]), 5)
            self.assertTrue(parsed["dry_run"])

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = p3.main(["--run-id", "v5-cli-plan", "--print-plan-json"])
            self.assertEqual(rc2, 0)
            plan_json = json.loads(buf2.getvalue())
            self.assertEqual(set(plan_json.keys()), {"W1", "W2", "W3", "W4", "W5"})




class SequentialCampaignAndResilientCleanupTests(unittest.TestCase):
    def test_full_5_wave_campaign_peak_vcpu_never_exceeds_32_and_force_delete_fallback(self) -> None:
        active_vms: dict[str, str] = {}
        peak_vcpus = 0
        peak_hdb = 0
        first_delete_failed = [False]
        force_delete_called = [False]

        def fake_runner(cmd, env, timeout_s):
            nonlocal peak_vcpus, peak_hdb
            if cmd[:4] == ["gcloud", "compute", "instances", "list"]:
                payload = [{"name": n, "status": "RUNNING"} for n in sorted(active_vms)]
                return p3.CommandResult(0, json.dumps(payload), "")
            if cmd[:4] == ["gcloud", "compute", "instances", "create"]:
                name = cmd[4]
                mtype = next(a.split("=", 1)[1] for a in cmd if a.startswith("--machine-type="))
                active_vms[name] = mtype
                cur_vcpus = sum(p3.MACHINE_CATALOG[mt]["vcpus"] for mt in active_vms.values())
                peak_vcpus = max(peak_vcpus, cur_vcpus)
                cur_hdb = len(active_vms) * 120
                peak_hdb = max(peak_hdb, cur_hdb)
                return p3.CommandResult(0, "CREATED", "")
            if cmd[:4] == ["gcloud", "compute", "instances", "delete"]:
                if not first_delete_failed[0]:
                    first_delete_failed[0] = True
                    return p3.CommandResult(1, "", "TRANSIENT_DELETE_ERROR")
                if "--no-graceful-shutdown" in cmd:
                    force_delete_called[0] = True
                for tok in cmd[4:]:
                    if tok.startswith("--"):
                        break
                    active_vms.pop(tok, None)
                return p3.CommandResult(0, "DELETED", "")
            if cmd[:4] == ["gcloud", "compute", "instances", "describe"]:
                return p3.CommandResult(0, "10.72.0.55\n", "")
            if cmd[:3] == ["gcloud", "compute", "scp"] and ":/var/tmp/athena_artifacts/*" in cmd[-3]:
                dest = Path(cmd[-2])
                _write_verified_bundle(
                    dest,
                    {
                        "raw/wave.json": b'{"ok":true}',
                        "parquet/runs_v5.parquet": _make_parquet_bytes("runs_v5"),
                        "parquet/macroblock_timings_v5.parquet": _make_parquet_bytes("macroblock_timings_v5"),
                        "parquet/page_observations_v5.parquet": _make_parquet_bytes("page_observations_v5"),
                    },
                )
                return p3.CommandResult(0, "", "")
            return p3.CommandResult(0, "[]", "")

        with tempfile.TemporaryDirectory() as td:
            orch = p3.Plane3Orchestrator(runner=fake_runner, sleep_fn=lambda _: None)
            summary = orch.run_campaign(
                run_id="v5-full5",
                wave_ids=("W1", "W2", "W3", "W4", "W5"),
                local_work_root=Path(td),
                ensure_wave0=False,
            )
            self.assertEqual(len(summary["waves"]), 5)
            self.assertEqual(peak_vcpus, 32)
            self.assertLessEqual(peak_vcpus, p3.VERIFIED_QUOTAS.cpus_all_regions)
            self.assertEqual(active_vms, {})
            self.assertTrue(force_delete_called[0])
            self.assertGreater(summary["total_estimated_cost_usd"], 0.0)

    def test_orphan_vm_remaining_after_delete_raises_error(self) -> None:
        plans = p3.build_default_wave_plans("v5-orphan")
        w5 = plans["W5"]
        created = [False]

        def runner_stuck_orphan(cmd, env, timeout_s):
            if cmd[:4] == ["gcloud", "compute", "instances", "list"]:
                if not created[0]:
                    return p3.CommandResult(0, "[]", "")
                return p3.CommandResult(0, '[{"name":"stuck-orphan","status":"STOPPING"}]', "")
            if cmd[:4] == ["gcloud", "compute", "instances", "create"]:
                created[0] = True
                return p3.CommandResult(0, "CREATED", "")
            if cmd[:3] == ["gcloud", "compute", "scp"] and ":/var/tmp/athena_artifacts/*" in cmd[-3]:
                _write_verified_bundle(Path(cmd[-2]), {"raw/x.json": b"{}"})
                return p3.CommandResult(0, "", "")
            return p3.CommandResult(0, "OK", "")

        with tempfile.TemporaryDirectory() as td:
            orch = p3.Plane3Orchestrator(runner=runner_stuck_orphan, sleep_fn=lambda _: None)
            with self.assertRaises(p3.OrchestratorError):
                orch.run_wave(w5, run_id="v5-orphan", local_work_root=Path(td))




class AdversarialHardeningRegressionTests(unittest.TestCase):
    def test_gcs_rsync_and_bq_global_flag_alignment(self) -> None:
        up = p3.build_gcs_upload_command(
            Path("/tmp/w3/artifacts"),
            "gs://athena-bench-evidence-261017/plane3/r1/W3/",
        )
        self.assertEqual(up[:4], ["gcloud", "storage", "rsync", "--recursive"])
        self.assertEqual(up[5], "gs://athena-bench-evidence-261017/plane3/r1/W3")

        bq_cmd = p3.build_bq_load_command(
            "runs_v5",
            "gs://athena-bench-evidence-261017/plane3/r1/W3/parquet/runs_v5.parquet",
        )
        load_idx = bq_cmd.index("load")
        self.assertLess(bq_cmd.index("--project_id=athena-core-research-261017"), load_idx)
        self.assertLess(bq_cmd.index("--location=us-central1"), load_idx)
        self.assertGreater(bq_cmd.index("--label"), load_idx)
        self.assertEqual(bq_cmd[bq_cmd.index("--label") + 1], p3.DAK_BQ_LABEL)

    def test_two_vm_three_phase_lifecycle_and_sut_stop_on_loadgen_failure(self) -> None:
        plans = p3.build_default_wave_plans("v5-sync")
        w3 = plans["W3"]
        ssh_events: list[tuple[str, str]] = []
        active_vms: set[str] = set()

        def runner_lg_fails(cmd, env, timeout_s):
            if cmd[:4] == ["gcloud", "compute", "instances", "list"]:
                return p3.CommandResult(0, json.dumps([{"name": n} for n in sorted(active_vms)]), "")
            if cmd[:4] == ["gcloud", "compute", "instances", "create"]:
                active_vms.add(cmd[4])
                return p3.CommandResult(0, "CREATED", "")
            if cmd[:4] == ["gcloud", "compute", "instances", "delete"]:
                for tok in cmd[4:]:
                    if tok.startswith("--"):
                        break
                    active_vms.discard(tok)
                return p3.CommandResult(0, "DELETED", "")
            if cmd[:4] == ["gcloud", "compute", "instances", "describe"]:
                return p3.CommandResult(0, "10.72.0.42\n", "")
            if cmd[:3] == ["gcloud", "compute", "ssh"]:
                vm_name = cmd[3]
                remote = next(a.split("=", 1)[1] for a in cmd if a.startswith("--command="))
                if remote != "true":
                    ssh_events.append((vm_name, remote))
                if "SUT_INTERNAL_IP=" in remote:
                    return p3.CommandResult(1, "", "LOADGEN_BOOM")
                return p3.CommandResult(0, "OK", "")
            return p3.CommandResult(0, "OK", "")

        with tempfile.TemporaryDirectory() as td:
            orch = p3.Plane3Orchestrator(runner=runner_lg_fails, sleep_fn=lambda _: None)
            with self.assertRaises(p3.CommandExecutionError):
                orch.run_wave(w3, run_id="v5-sync", local_work_root=Path(td))

            self.assertEqual(len(ssh_events), 3)
            self.assertIn("SUT_PHASE=start", ssh_events[0][1])
            self.assertIn("SUT_INTERNAL_IP=10.72.0.42", ssh_events[1][1])
            self.assertIn("SUT_PHASE=stop", ssh_events[2][1])
            self.assertEqual(active_vms, set())

            receipt_file = Path(td) / "v5-sync" / "W3" / "receipt_W3.json"
            self.assertTrue(receipt_file.is_file())
            rec = json.loads(receipt_file.read_text(encoding="utf-8"))
            self.assertEqual(rec["status"], "failed")
            self.assertIn("LOADGEN_BOOM", rec["error"])
            self.assertEqual(rec["orphan_vms_after_cleanup"], [])

    def test_duration_bounds_intermediate_symlink_and_script_validity(self) -> None:
        import ipaddress
        import subprocess

        for bad_dur in ("", "0s", "0h", "30s", "90s", "10d"):
            bad = p3.VmSpec(
                name="athena-bad-dur",
                role="cdm",
                machine_type="n4-standard-16",
                max_run_duration=bad_dur,
            )
            with self.assertRaises(p3.SpecValidationError):
                p3.validate_vm_spec(bad)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "bundle"
            outside = Path(td) / "outside"
            root.mkdir()
            outside.mkdir()
            secret = outside / "secret.bin"
            secret.write_bytes(b"secret-payload")
            (root / "sub").symlink_to(outside, target_is_directory=True)
            digest = hashlib.sha256(b"secret-payload").hexdigest()
            (root / "SHA256SUMS.txt").write_text(f"{digest}  sub/secret.bin\n", encoding="utf-8")
            with self.assertRaises(p3.ManifestVerificationError):
                p3.verify_sha256_manifest(root)

        plans = p3.build_default_wave_plans("v5-bashcheck")
        for wid, pl in plans.items():
            for role, script in pl.remote_scripts.items():
                res = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
                self.assertEqual(res.returncode, 0, f"{wid}/{role} bash -n failed: {res.stderr}")

        lg_w3 = plans["W3"].remote_scripts["loadgen"]
        self.assertNotIn("fd00:72:he::", lg_w3)
        self.assertIn("fd00:72:4845::2/64", lg_w3)
        self.assertIn("link set veth_he_c up", lg_w3)
        self.assertIn("tc qdisc add dev", lg_w3)
        ipaddress.ip_interface("fd00:72:4845::2/64")

        w2_s = plans["W2"].remote_scripts["sut"]
        self.assertIn("CPUQuota=", w2_s)
        self.assertIn("bolt-19", w2_s)
        self.assertIn("llvm-bolt-19", w2_s)
        self.assertIn("merge-fdata-19", w2_s)
        self.assertIn("llvm-bolt", plans["W1"].remote_scripts["sut"])
        self.assertIn("-Cprofile-generate=", w2_s)
        self.assertNotIn("llvm-bolt", plans["W3"].remote_scripts["sut"])
        self.assertNotIn("llvm-bolt", plans["W4"].remote_scripts["sut"])

        w5_s = plans["W5"].remote_scripts["cdm"]
        self.assertIn("MathThreeTierOracle", w5_s)
        self.assertIn("evaluate_visual_cdm", w5_s)
        self.assertNotIn("--visual-cdm-full", w5_s)

    def test_repo_bundle_staging_via_iap_scp(self) -> None:
        plans = p3.build_default_wave_plans("v5-stage")
        w5 = plans["W5"]
        cmds: list[list[str]] = []

        def fake_runner(cmd, env, timeout_s):
            cmds.append(list(cmd))
            if cmd[:4] == ["gcloud", "compute", "instances", "list"]:
                return p3.CommandResult(0, "[]", "")
            if cmd[:3] == ["gcloud", "compute", "scp"] and ":/var/tmp/athena_artifacts/*" in cmd[-3]:
                _write_verified_bundle(
                    Path(cmd[-2]),
                    {
                        "raw/w5.json": b"{}",
                        "parquet/runs_v5.parquet": _make_parquet_bytes("runs_v5"),
                        "parquet/page_observations_v5.parquet": _make_parquet_bytes("page_observations_v5"),
                    },
                )
                return p3.CommandResult(0, "", "")
            return p3.CommandResult(0, "OK", "")

        with tempfile.TemporaryDirectory() as td:
            tarball = Path(td) / "athena_repo.tar.gz"
            tarball.write_bytes(b"fake-tar-gz")
            orch = p3.Plane3Orchestrator(runner=fake_runner, sleep_fn=lambda _: None)
            receipt = orch.run_wave(
                w5,
                run_id="v5-stage",
                local_work_root=Path(td),
                repo_bundle_tarball=tarball,
            )
            self.assertEqual(receipt.status, "completed")
            self.assertTrue(
                any(c[:3] == ["gcloud", "compute", "scp"] and ":/tmp/athena_repo.tar.gz" in c[-2] for c in cmds)
            )
            self.assertTrue(
                any(c[:3] == ["gcloud", "compute", "ssh"] and any("sha256sum -c -" in a and "tar --no-same-owner -xzf /tmp/athena_repo.tar.gz" in a for a in c) for c in cmds)
            )



class Plane3CouncilBlockerRemediationTests(unittest.TestCase):
    """Regression suite covering ALL Athena-Council [P3-B1..B4] blockers."""

    def test_p3_b1_real_binaries_no_poisoning_toolchains_allocators_bolt_and_timeouts(self) -> None:
        waves = p3.build_default_wave_plans("council-p3b1")
        w1_script = waves["W1"].remote_scripts["sut"]
        w2_script = waves["W2"].remote_scripts["sut"]

        # 1. Real crate feature + real binaries + real non-placeholder URLs
        for script in (w1_script, w2_script):
            self.assertIn("--features research-probes --bin core_probe", script)
            self.assertIn("--features engine --bin mode_a_cpu --bin mode_a_mem --bin mode_b_pool", script)
            self.assertIn("https://en.wikipedia.org/wiki/HTML", script)
            self.assertNotIn("example.invalid", script)
            self.assertNotIn("example.org", script)
            self.assertNotIn("--mode mode-a-cpu-mem", script)
            self.assertNotIn("--pgo-train", script)
            self.assertNotIn("--bolt-train", script)
            self.assertNotIn("--allocator", script)
            # Debian-13 apt + rustup 1.99.1 / 1.100.0 + llvm-tools-preview
            self.assertIn("rustup toolchain install", script)
            self.assertIn("1.99.1", script)
            self.assertIn("1.100.0", script)
            self.assertIn("llvm-tools-preview", script)
            # LD_PRELOAD for jemalloc & mimalloc, unset for glibc
            self.assertIn("LD_PRELOAD", script)
            self.assertIn("libjemalloc", script)
            self.assertIn("libmimalloc", script)
            self.assertIn("resolve_allocator_so", script)
            self.assertIn('-E "LD_PRELOAD=${ALLOC_SO}"', script)
            # Fail-closed non-empty profile checks
            self.assertIn("merged.profdata", script)
            # Zero || true on any PGO/BOLT/cargo/core_probe/mode_a/mode_b execution line
            for line in script.splitlines():
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                if any(
                    tok in stripped
                    for tok in (
                        "llvm-profdata",
                        "llvm-bolt",
                        "perf2bolt",
                        "perf record",
                        "core_probe",
                        "mode_a_cpu",
                        "mode_a_mem",
                        "mode_b_pool",
                        "cargo build",
                    )
                ):
                    self.assertNotIn("|| true", stripped, f"Forbidden || true on line: {stripped}")

        # 2. Debian 13 bolt-19 + libbolt-19-dev + llvm-bolt-19/merge-fdata-19 across W1 (x86_64) & W2 (ARM64)
        for bolt_s in (w1_script, w2_script):
            self.assertIn("bolt-19", bolt_s)
            self.assertIn("libbolt-19-dev", bolt_s)
            self.assertIn("llvm-bolt-19", bolt_s)
            self.assertIn("llvm-bolt", bolt_s)
            self.assertIn("merge-fdata-19", bolt_s)
            self.assertIn("merge-fdata", bolt_s)
            self.assertIn("--instrument", bolt_s)
            self.assertIn(".fdata", bolt_s)
            self.assertIn("-Clink-arg=-Wl,--emit-relocs", bolt_s)
            self.assertNotIn("libjemalloc2 bolt", bolt_s)
            self.assertNotIn("perf2bolt", bolt_s)
            self.assertNotIn("bolt_opt", bolt_s)

        # 3. Safe timeout math strictly < max_run_duration - 20m across all waves + 9-cell soak split
        for wid, wave in waves.items():
            safe_exec = p3.compute_safe_exec_timeout_s(wave)
            min_max_run = min(p3.parse_gce_duration_seconds(vm.max_run_duration) for vm in wave.vms)
            self.assertLessEqual(
                safe_exec,
                min_max_run - 1200,
                f"{wid}: safe_exec={safe_exec}s violates 20m margin against max_run={min_max_run}s",
            )
            self.assertGreater(safe_exec, 0)
        per_cell = p3.compute_per_cell_soak_timeout_s(7200, cells=9)
        self.assertLessEqual(per_cell * 9, 7200)
        self.assertGreater(per_cell, 0)

    def test_p3_b2_dynamic_nic_tc_sut_filter_h2_mcp_vpc_and_w5_fail_closed(self) -> None:
        waves = p3.build_default_wave_plans("council-p3b2")
        for wid in ("W3", "W4"):
            sut_script = waves[wid].remote_scripts["sut"]
            lg_script = waves[wid].remote_scripts["loadgen"]
            # No hardcoded ens4 anywhere
            self.assertNotIn("ens4", sut_script)
            self.assertNotIn("ens4", lg_script)
            # Dynamic NIC detection + SUT-filtered tc prio/htb + tso/gso off + burst >= 256kb
            self.assertIn("ip -o route get", lg_script)
            self.assertIn("ip -o -4 route show to default", lg_script)
            self.assertIn("tc qdisc add dev", lg_script)
            self.assertIn("prio", lg_script)
            self.assertIn("prio bands 3", lg_script)
            self.assertIn("tso off gso off", lg_script)
            self.assertRegex(lg_script, r"burst\s+(256|512|1024)kb")
            self.assertIn("match ip dst", lg_script)
            # Real h2_torture_origin + mcp_sdk/rust VPC bind matching main.rs OriginPolicy
            self.assertIn("h2_torture_origin", sut_script)
            self.assertIn("athena-mcp-rust-fixture", sut_script)
            self.assertIn("ATHENA_MCP_BIND_HOST", sut_script)
            self.assertIn("ATHENA_MCP_ALLOWED_ORIGINS", sut_script)
            self.assertIn("ATHENA_MCP_PERSISTENT_MAX_CONCURRENCY", sut_script)
            self.assertIn("ATHENA_L03_AUTH_TOKEN", sut_script)
            self.assertIn("ATHENA_CORE_PROBE_BIN", sut_script)

        # W5 dependencies & split fail-closed gold self-check vs honest 6-contender evaluation
        w5_script = waves["W5"].remote_scripts["cdm"]
        for pkg in ("python3-html5lib", "python3-regex", "python3-lxml", "lmodern"):
            self.assertIn(pkg, w5_script)
        self.assertIn("COMPILE_ERROR", w5_script)
        self.assertIn("NOT_RUN", w5_script)
        self.assertIn("Visual CDM gold reference_latex self-check fail-closed invariant violated:", w5_script)
        self.assertIn("Visual CDM candidate fail-closed invariant violated:", w5_script)
        for cid in ("athena_core", "clean_html", "trafilatura", "readability", "justext", "resiliparse"):
            self.assertIn(cid, w5_script)

    def test_p3_b2_all_seven_generated_gce_scripts_pass_bash_n(self) -> None:
        waves = p3.build_default_wave_plans("council-bash-n")
        checked = 0
        for wid, wave in waves.items():
            for role, script in wave.remote_scripts.items():
                proc = subprocess.run(
                    ["bash", "-n"],
                    input=script,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"bash -n failed for {wid}/{role}: {proc.stderr}",
                )
                checked += 1
        self.assertEqual(checked, 8)

    def test_p3_b3_bidirectional_manifest_pulled_dir_cleanup_both_roles_and_bq_parquet(self) -> None:
        # 1. Bidirectional verify_sha256_manifest rejects unlisted extra file & unlisted symlink
        with tempfile.TemporaryDirectory() as td:
            art = Path(td)
            (art / "raw").mkdir()
            good = art / "raw" / "ok.json"
            good.write_text('{"ok": true}', encoding="utf-8")
            digest = hashlib.sha256(good.read_bytes()).hexdigest()
            (art / "SHA256SUMS.txt").write_text(f"{digest}  raw/ok.json\n", encoding="utf-8")
            verified = p3.verify_sha256_manifest(art)
            self.assertEqual(verified, {"raw/ok.json": digest})

            # Inject unlisted regular file -> MUST fail closed
            extra = art / "raw" / "unlisted_poison.json"
            extra.write_text('{"poison": true}', encoding="utf-8")
            with self.assertRaises(p3.ManifestVerificationError):
                p3.verify_sha256_manifest(art)
            extra.unlink()

            # Inject unlisted symlink -> MUST fail closed
            sym = art / "raw" / "evil_link.json"
            sym.symlink_to(good)
            with self.assertRaises(p3.ManifestVerificationError):
                p3.verify_sha256_manifest(art)
            sym.unlink()

        # 2. BigQuery TIMESTAMP/JSON Parquet normalization & compatibility validator
        import pyarrow as pa
        import pyarrow.parquet as pq

        with tempfile.TemporaryDirectory() as td:
            legacy_path = Path(td) / "runs_v5_legacy.parquet"
            legacy_tbl = pa.table(
                {
                    "run_id": pa.array(["r1"], type=pa.string()),
                    "recorded_at": pa.array(["2026-11-25T10:00:00Z"], type=pa.string()),
                    "config_json": pa.array(['{"wave":"W1"}'], type=pa.string()),
                }
            )
            pq.write_table(legacy_tbl, legacy_path)
            ok_before, issues = p3.validate_parquet_bq_compatibility(legacy_path, "runs_v5")
            self.assertFalse(ok_before)
            self.assertTrue(len(issues) >= 2)

            norm_path = Path(td) / "runs_v5_norm.parquet"
            p3.normalize_parquet_for_bigquery(legacy_path, "runs_v5", out_path=norm_path)
            ok_after, issues_after = p3.validate_parquet_bq_compatibility(norm_path, "runs_v5")
            self.assertTrue(ok_after, f"Normalized parquet failed BQ compat: {issues_after}")

            # Corrupted Parquet file MUST fail closed
            bad_pq = Path(td) / "bad.parquet"
            bad_pq.write_bytes(b"NOT_A_PARQUET_FILE")
            with self.assertRaises(p3.ManifestVerificationError):
                p3.validate_parquet_bq_compatibility(bad_pq, "runs_v5")
            with self.assertRaises(p3.OrchestratorError):
                p3.normalize_parquet_for_bigquery(bad_pq, "runs_v5")

        # 3. Stale pulled_dir cleanup AND both sut + loadgen Parquet upload + BigQuery load
        w3 = p3.build_default_wave_plans("council-both-roles")["W3"]
        cmds: list[list[str]] = []

        def fake_runner(
            cmd: list[str], env: dict[str, str], timeout_s: float
        ) -> p3.CommandResult:
            cmds.append(list(cmd))
            if cmd[:4] == ["gcloud", "compute", "instances", "describe"]:
                return p3.CommandResult(0, "10.128.0.55\n", "")
            if cmd[:4] == ["gcloud", "compute", "instances", "list"]:
                return p3.CommandResult(0, "[]", "")
            if cmd[:3] == ["gcloud", "compute", "scp"] and any(":/var/tmp/athena_artifacts/*" in a for a in cmd):
                dest = Path(cmd[-2])
                pq_dir = dest / "parquet"
                pq_dir.mkdir(parents=True, exist_ok=True)
                entries: list[str] = []
                for tbl in w3.expected_parquet_tables:
                    f = pq_dir / f"{tbl}.parquet"
                    f.write_bytes(_make_parquet_bytes(tbl))
                    entries.append(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  parquet/{tbl}.parquet")
                (dest / "SHA256SUMS.txt").write_text("\n".join(entries) + "\n", encoding="utf-8")
                return p3.CommandResult(0, "", "")
            return p3.CommandResult(0, "OK", "")

        with tempfile.TemporaryDirectory() as td:
            work_root = Path(td)
            stale_dir = work_root / "council-both-roles" / "W3" / "artifacts" / "sut" / "raw"
            stale_dir.mkdir(parents=True, exist_ok=True)
            stale_file = stale_dir / "stale_from_previous_run.json"
            stale_file.write_text('{"stale": true}', encoding="utf-8")

            orch = p3.Plane3Orchestrator(runner=fake_runner, sleep_fn=lambda _: None)
            receipt = orch.run_wave(w3, run_id="council-both-roles", local_work_root=work_root)
            self.assertEqual(receipt.status, "completed")
            # Stale file wiped before pull & NOT present
            self.assertFalse(stale_file.exists())
            # Both sut/ AND loadgen/ Parquet URIs loaded into BigQuery
            self.assertTrue(any("/sut/" in u for u in receipt.bq_loaded_uris))
            self.assertTrue(any("/loadgen/" in u for u in receipt.bq_loaded_uris))
            self.assertTrue(any("/bq_normalized/sut/" in u for u in receipt.bq_loaded_uris))
            self.assertTrue(any("/bq_normalized/loadgen/" in u for u in receipt.bq_loaded_uris))
            self.assertEqual(len(receipt.bq_loaded_uris), 2 * len(w3.expected_parquet_tables))

    def test_p3_b4_budget_cap_unbounded_default_enforcement_and_wave0_hardening(self) -> None:
        # 1. Default budget_cap_usd is unbounded (None), explicit cap enforced, invalid caps rejected
        orch_default = p3.Plane3Orchestrator(dry_run=True, sleep_fn=lambda _: None)
        self.assertIsNone(orch_default.budget_cap_usd)
        with tempfile.TemporaryDirectory() as td:
            res = orch_default.run_campaign(
                wave_ids=("W5",),
                run_id="budget-unbounded",
                local_work_root=Path(td),
                ensure_wave0=False,
            )
            self.assertIsNone(res["budget_cap_usd"])
            self.assertTrue(res["budget_unbounded"])
            self.assertGreater(res["planned_total_estimated_cost_usd"], 0.0)
            self.assertEqual(len(res["cost_log"]), 1)

        with self.assertRaises(p3.SpecValidationError):
            p3.Plane3Orchestrator(dry_run=True, budget_cap_usd=-1.0)
        with self.assertRaises(p3.SpecValidationError):
            p3.Plane3Orchestrator(dry_run=True, budget_cap_usd=float("nan"))

        orch_capped = p3.Plane3Orchestrator(dry_run=True, budget_cap_usd=0.01, sleep_fn=lambda _: None)
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(p3.BudgetExceededError):
                orch_capped.run_campaign(
                    wave_ids=("W1",),
                    run_id="budget-exceeded",
                    local_work_root=Path(td),
                    ensure_wave0=False,
                )

        # CLI --print-plan-json reflects explicit --budget-cap-usd and None default
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = p3.main(["--print-plan-json", "--waves", "W5"])
        self.assertEqual(rc, 0)
        plan_default = json.loads(buf.getvalue())
        self.assertIsNone(plan_default["W5"]["budget_cap_usd"])

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = p3.main(["--print-plan-json", "--waves", "W5", "--budget-cap-usd", "42.5"])
        self.assertEqual(rc2, 0)
        plan_capped = json.loads(buf2.getvalue())
        self.assertEqual(plan_capped["W5"]["budget_cap_usd"], 42.5)

        # 2. Hardened ensure_wave0_ready(): rejects sourceRanges firewall, wrong GCS region, non-404 errors
        def fw_source_ranges_runner(cmd: list[str], env: dict[str, str], timeout_s: float) -> p3.CommandResult:
            if cmd[:3] == ["gcloud", "compute", "routers"]:
                return p3.CommandResult(
                    0,
                    json.dumps([{"name": p3.ROUTER_NAME, "network": f"projects/p/global/networks/{p3.VPC_NETWORK}", "nats": [{"name": p3.NAT_NAME}]}]),
                    "",
                )
            if cmd[:3] == ["gcloud", "compute", "firewall-rules"]:
                return p3.CommandResult(
                    0,
                    json.dumps([{"name": p3.FIREWALL_LOADGEN_TO_SUT, "sourceRanges": ["0.0.0.0/0"]}]),
                    "",
                )
            return p3.CommandResult(0, "[]", "")

        with self.assertRaises(p3.SpecValidationError):
            p3.Plane3Orchestrator(runner=fw_source_ranges_runner).ensure_wave0_ready()

        def gcs_auth_error_runner(cmd: list[str], env: dict[str, str], timeout_s: float) -> p3.CommandResult:
            if cmd[:3] == ["gcloud", "compute", "routers"]:
                return p3.CommandResult(
                    0,
                    json.dumps([{"name": p3.ROUTER_NAME, "network": p3.VPC_NETWORK, "nats": [{"name": p3.NAT_NAME}]}]),
                    "",
                )
            if cmd[:3] == ["gcloud", "compute", "firewall-rules"]:
                return p3.CommandResult(
                    0,
                    json.dumps([
                        {"name": p3.FIREWALL_LOADGEN_TO_SUT, "sourceTags": [p3.LOADGEN_TAG], "targetTags": [p3.SUT_TAG]},
                        {"name": p3.FIREWALL_SUT_TO_LOADGEN, "sourceTags": [p3.SUT_TAG], "targetTags": [p3.LOADGEN_TAG]},
                    ]),
                    "",
                )
            if cmd[:3] == ["gcloud", "storage", "buckets"]:
                return p3.CommandResult(1, "", "ERROR: PERMISSION_DENIED: Caller lacks storage.buckets.get")
            return p3.CommandResult(0, "{}", "")

        with self.assertRaises(p3.CommandExecutionError):
            p3.Plane3Orchestrator(runner=gcs_auth_error_runner).ensure_wave0_ready()

        def wrong_gcs_region_runner(cmd: list[str], env: dict[str, str], timeout_s: float) -> p3.CommandResult:
            if cmd[:3] == ["gcloud", "compute", "routers"]:
                return p3.CommandResult(
                    0,
                    json.dumps([{"name": p3.ROUTER_NAME, "network": p3.VPC_NETWORK, "nats": [{"name": p3.NAT_NAME}]}]),
                    "",
                )
            if cmd[:3] == ["gcloud", "compute", "firewall-rules"]:
                return p3.CommandResult(
                    0,
                    json.dumps([
                        {"name": p3.FIREWALL_LOADGEN_TO_SUT, "sourceTags": [p3.LOADGEN_TAG], "targetTags": [p3.SUT_TAG]},
                        {"name": p3.FIREWALL_SUT_TO_LOADGEN, "sourceTags": [p3.SUT_TAG], "targetTags": [p3.LOADGEN_TAG]},
                    ]),
                    "",
                )
            if cmd[:3] == ["gcloud", "storage", "buckets"]:
                return p3.CommandResult(
                    0,
                    json.dumps([{"name": p3.GCS_ARCHIVE_BUCKET.removeprefix("gs://"), "location": "US-EAST1", "uniform_bucket_level_access": True}]),
                    "",
                )
            return p3.CommandResult(0, "{}", "")

        with self.assertRaises(p3.SpecValidationError):
            p3.Plane3Orchestrator(runner=wrong_gcs_region_runner).ensure_wave0_ready()

    def test_review_hardening_real_cli_flags_bool_parquet_and_unconditional_wave0(self) -> None:
        import pyarrow as pa
        import pyarrow.parquet as pq

        plans = p3.build_default_wave_plans("v5-rev-01")
        for wid in ("W1", "W2"):
            script = plans[wid].remote_scripts["sut"]
            self.assertNotIn("--charset-mode auto", script)
            self.assertIn("--charset-mode sniffing_enabled", script)
            self.assertIn('< "${BENCH_HTML}"', script)
            self.assertIn('export PATH="${PATH}:/usr/sbin:/sbin"', script)

        for wid in ("W3", "W4"):
            sut_s = plans[wid].remote_scripts["sut"]
            lg_s = plans[wid].remote_scripts["loadgen"]
            self.assertIn('export PATH="${PATH}:/usr/sbin:/sbin"', sut_s)
            self.assertIn('export PATH="${PATH}:/usr/sbin:/sbin"', lg_s)
            self.assertIn('_stop_pid_file "${MCP_PID_FILE}"', sut_s)
            self.assertIn('PYTHONPATH="${REPO_DIR}"', lg_s)
            self.assertIn("ATHENA_L03_AUTH_TOKEN=", lg_s)

        # Strict BOOL parsing & NOT NULL checks in normalize_parquet_for_bigquery
        with tempfile.TemporaryDirectory() as td:
            fp_bool = Path(td) / "macroblock_timings_v5.parquet"
            pq.write_table(
                pa.table({
                    "run_id": ["r1", "r2", "r3", "r4"],
                    "recorded_at": ["2026-11-25T10:00:00Z"] * 4,
                    "is_warmup": ["false", "0", "true", "1"],
                }),
                fp_bool,
            )
            p3.normalize_parquet_for_bigquery(fp_bool, "macroblock_timings_v5")
            out_tbl = pq.read_table(fp_bool)
            self.assertEqual(out_tbl.column("is_warmup").to_pylist(), [False, False, True, True])

            fp_bad_bool = Path(td) / "bad_bool.parquet"
            pq.write_table(
                pa.table({
                    "run_id": ["r1"],
                    "recorded_at": ["2026-11-25T10:00:00Z"],
                    "is_warmup": [2],
                }),
                fp_bad_bool,
            )
            with self.assertRaises(p3.SpecValidationError):
                p3.normalize_parquet_for_bigquery(fp_bad_bool, "macroblock_timings_v5")

            fp_null_json = Path(td) / "null_json.parquet"
            pq.write_table(
                pa.table({
                    "run_id": ["r1"],
                    "recorded_at": ["2026-11-25T10:00:00Z"],
                    "config_json": pa.array([None], type=pa.string()),
                }),
                fp_null_json,
            )
            with self.assertRaises(p3.SpecValidationError):
                p3.normalize_parquet_for_bigquery(fp_null_json, "runs_v5")

        # Unconditional Wave-0 validation rejects tagless firewalls, serviceAccounts, missing UBLA/location/network
        def _make_wave0_runner(router_obj, fw_list, bkt_obj, bq_obj):
            def _run(cmd, env, timeout_s):
                if cmd[:3] == ["gcloud", "compute", "routers"]:
                    return p3.CommandResult(0, json.dumps([router_obj]), "")
                if cmd[:3] == ["gcloud", "compute", "firewall-rules"]:
                    return p3.CommandResult(0, json.dumps(fw_list), "")
                if cmd[:3] == ["gcloud", "storage", "buckets"]:
                    return p3.CommandResult(0, json.dumps([bkt_obj]), "")
                if cmd[0] == "bq":
                    return p3.CommandResult(0, json.dumps(bq_obj), "")
                return p3.CommandResult(0, "[]", "")
            return _run

        good_router = {"name": p3.ROUTER_NAME, "network": p3.VPC_NETWORK, "nats": [{"name": p3.NAT_NAME}]}
        good_fws = [
            {"name": p3.FIREWALL_LOADGEN_TO_SUT, "sourceTags": [p3.LOADGEN_TAG], "targetTags": [p3.SUT_TAG]},
            {"name": p3.FIREWALL_SUT_TO_LOADGEN, "sourceTags": [p3.SUT_TAG], "targetTags": [p3.LOADGEN_TAG]},
        ]
        good_bkt = {"name": p3.GCS_ARCHIVE_BUCKET.removeprefix("gs://"), "location": "US-CENTRAL1", "uniform_bucket_level_access": True}
        good_bq = {"id": "exists", "location": "us-central1"}

        # Tagless wide-open firewall rejected
        with self.assertRaises(p3.SpecValidationError):
            p3.Plane3Orchestrator(
                runner=_make_wave0_runner(good_router, [{"name": p3.FIREWALL_LOADGEN_TO_SUT}, good_fws[1]], good_bkt, good_bq)
            ).ensure_wave0_ready()

        # Service-account firewall rejected
        with self.assertRaises(p3.SpecValidationError):
            p3.Plane3Orchestrator(
                runner=_make_wave0_runner(
                    good_router,
                    [{**good_fws[0], "sourceServiceAccounts": ["sa@proj.iam.gserviceaccount.com"]}, good_fws[1]],
                    good_bkt,
                    good_bq,
                )
            ).ensure_wave0_ready()

        # Missing router network rejected
        with self.assertRaises(p3.SpecValidationError):
            p3.Plane3Orchestrator(
                runner=_make_wave0_runner({"name": p3.ROUTER_NAME, "nats": [{"name": p3.NAT_NAME}]}, good_fws, good_bkt, good_bq)
            ).ensure_wave0_ready()

        # Missing UBLA flag rejected
        with self.assertRaises(p3.SpecValidationError):
            p3.Plane3Orchestrator(
                runner=_make_wave0_runner(good_router, good_fws, {"name": good_bkt["name"], "location": "US-CENTRAL1"}, good_bq)
            ).ensure_wave0_ready()

        # Missing BQ location rejected
        with self.assertRaises(p3.SpecValidationError):
            p3.Plane3Orchestrator(
                runner=_make_wave0_runner(good_router, good_fws, good_bkt, {"id": "exists"})
            ).ensure_wave0_ready()



class Plane3AuditRemediationTests(unittest.TestCase):
    """Deep behavioral regression tests for [A-BD1], [A-BD2], [A-BD3], [A-NC1], [A-NC5]."""

    def test_a_bd1_bolt19_resolution_and_arm64_w2_support(self) -> None:
        plans = p3.build_default_wave_plans("audit-abd1")
        for wid in ("W1", "W2"):
            s = plans[wid].remote_scripts["sut"]
            self.assertIn("bolt-19 libbolt-19-dev", s)
            self.assertIn("resolve_llvm_bolt", s)
            self.assertIn("resolve_merge_fdata", s)
            self.assertIn("resolve_bolt_rt_instr", s)
            self.assertIn("llvm-bolt-19", s)
            self.assertIn("merge-fdata-19", s)
            self.assertIn("libbolt_rt_instr.a", s)
            self.assertIn('"bolt_enabled": true', s)
            self.assertNotIn("libjemalloc2 bolt", s)

        # W3/W4 two-VM SUTs do not install BOLT
        for wid in ("W3", "W4"):
            sut_s = plans[wid].remote_scripts["sut"]
            self.assertNotIn("bolt-19", sut_s)
            self.assertNotIn("resolve_llvm_bolt", sut_s)

        # Execute real bash resolution functions extracted from W2 script under controlled PATHs
        w2_s = plans["W2"].remote_scripts["sut"]
        start = w2_s.index("resolve_llvm_bolt() {")
        end = w2_s.index("bootstrap_debian13_rust_env() {")
        helpers_sh = w2_s[start:end]

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # Case 1: Debian 13 versioned binaries (llvm-bolt-19 + merge-fdata-19)
            bin19 = td_path / "bin19"
            bin19.mkdir()
            for name in ("llvm-bolt-19", "merge-fdata-19"):
                f = bin19 / name
                f.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                f.chmod(0o755)
            r1 = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f"{helpers_sh}\nresolve_llvm_bolt\nresolve_merge_fdata\n"],
                env={"PATH": f"{bin19}:/usr/bin:/bin"},
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            lines1 = r1.stdout.strip().splitlines()
            self.assertTrue(lines1[0].endswith("/llvm-bolt-19"), lines1)
            self.assertTrue(lines1[1].endswith("/merge-fdata-19"), lines1)

            # Case 2: Unversioned binaries (llvm-bolt + merge-fdata)
            bin_unv = td_path / "bin_unv"
            bin_unv.mkdir()
            for name in ("llvm-bolt", "merge-fdata"):
                f = bin_unv / name
                f.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                f.chmod(0o755)
            r2 = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f"{helpers_sh}\nresolve_llvm_bolt\nresolve_merge_fdata\n"],
                env={"PATH": f"{bin_unv}:/usr/bin:/bin"},
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            lines2 = r2.stdout.strip().splitlines()
            self.assertTrue(lines2[0].endswith("/llvm-bolt"), lines2)
            self.assertTrue(lines2[1].endswith("/merge-fdata"), lines2)

            # Case 3: Only Thunderbolt boltd/boltctl present -> MUST fail closed
            bin_tb = td_path / "bin_tb"
            bin_tb.mkdir()
            for name in ("boltd", "boltctl"):
                f = bin_tb / name
                f.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                f.chmod(0o755)
            r3 = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f"{helpers_sh}\nresolve_llvm_bolt\n"],
                env={"PATH": f"{bin_tb}:/usr/bin:/bin"},
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(r3.returncode, 0)
            self.assertIn("FATAL:", r3.stderr)

    def test_a_bd2_unzip_in_debian13_rustup_bootstrap(self) -> None:
        plans = p3.build_default_wave_plans("audit-abd2")
        for wid in ("W1", "W2", "W3", "W4"):
            sut_s = plans[wid].remote_scripts["sut"]
            self.assertRegex(sut_s, r"apt-get install -y --no-install-recommends[\s\S]*\bunzip\b")

    def test_a_bd3_bq_normalized_outside_pulled_dir_preserves_manifest_on_1vm_w1_and_w5(self) -> None:
        for wid in ("W1", "W5"):
            wave = p3.build_default_wave_plans(f"audit-abd3-{wid.lower()}")[wid]
            cmds: list[list[str]] = []

            def make_runner(string_encoded: bool, expected_tables: tuple[str, ...]):
                def _run(cmd, env, timeout_s):
                    cmds.append(list(cmd))
                    if cmd[:4] == ["gcloud", "compute", "instances", "list"]:
                        return p3.CommandResult(0, "[]", "")
                    if cmd[:3] == ["gcloud", "compute", "scp"] and ":/var/tmp/athena_artifacts/*" in cmd[-3]:
                        dest = Path(cmd[-2])
                        bundle = {"raw/meta.json": b'{"ok":true}'}
                        for tbl in expected_tables:
                            bundle[f"parquet/{tbl}.parquet"] = _make_parquet_bytes(tbl, string_encoded=string_encoded)
                        _write_verified_bundle(dest, bundle)
                        return p3.CommandResult(0, "", "")
                    return p3.CommandResult(0, "OK", "")
                return _run

            with tempfile.TemporaryDirectory() as td:
                work_root = Path(td)
                run_id = f"audit-abd3-{wid.lower()}"
                wave_dir = work_root / run_id / wid
                pulled_dir = wave_dir / "artifacts"
                norm_dir = wave_dir / "bq_normalized"

                # Seed a stale file in sibling bq_normalized/ to verify cleanup too
                norm_dir.mkdir(parents=True, exist_ok=True)
                stale_norm = norm_dir / "stale.parquet"
                stale_norm.write_bytes(b"stale")

                orch = p3.Plane3Orchestrator(
                    runner=make_runner(True, wave.expected_parquet_tables),
                    sleep_fn=lambda _: None,
                )
                receipt = orch.run_wave(wave, run_id=run_id, local_work_root=work_root)
                self.assertEqual(receipt.status, "completed")
                self.assertFalse(stale_norm.exists())

                # 1. Normalized parquet staged OUTSIDE pulled_dir
                self.assertFalse((pulled_dir / "bq_normalized").exists())
                for tbl in wave.expected_parquet_tables:
                    staged = norm_dir / f"{tbl}.parquet"
                    self.assertTrue(staged.is_file(), f"Missing staged normalized parquet {staged}")
                    ok_bq, issues = p3.validate_parquet_bq_compatibility(staged, tbl)
                    self.assertTrue(ok_bq, f"{wid}/{tbl} normalized parquet invalid: {issues}")

                # 2. CRITICAL: verify_sha256_manifest(pulled_dir) MUST STILL PASS AFTER normalization!
                verified_after = p3.verify_sha256_manifest(pulled_dir)
                self.assertEqual(set(verified_after.keys()), set(receipt.verified_artifacts.keys()))

                # 3. Separate GCS rsync for pulled_dir AND sibling bq_normalized/
                rsync_cmds = [c for c in cmds if c[:3] == ["gcloud", "storage", "rsync"]]
                self.assertEqual(len(rsync_cmds), 2, rsync_cmds)
                self.assertEqual(Path(rsync_cmds[0][4]), pulled_dir)
                self.assertEqual(Path(rsync_cmds[1][4]), norm_dir)
                self.assertTrue(rsync_cmds[1][5].endswith("/bq_normalized"))

                # 4. BQ load URIs point at /bq_normalized/<tbl>.parquet
                for tbl in wave.expected_parquet_tables:
                    self.assertTrue(
                        any(u.endswith(f"/bq_normalized/{tbl}.parquet") for u in receipt.bq_loaded_uris),
                        receipt.bq_loaded_uris,
                    )

        # Also check compat_ok=True skips extra bq_normalized rsync and keeps pulled_dir verified
        w5 = p3.build_default_wave_plans("audit-abd3-native")["W5"]
        cmds_native: list[list[str]] = []

        def native_runner(cmd, env, timeout_s):
            cmds_native.append(list(cmd))
            if cmd[:4] == ["gcloud", "compute", "instances", "list"]:
                return p3.CommandResult(0, "[]", "")
            if cmd[:3] == ["gcloud", "compute", "scp"] and ":/var/tmp/athena_artifacts/*" in cmd[-3]:
                dest = Path(cmd[-2])
                bundle = {"raw/meta.json": b'{"ok":true}'}
                for tbl in w5.expected_parquet_tables:
                    bundle[f"parquet/{tbl}.parquet"] = _make_parquet_bytes(tbl, string_encoded=False)
                _write_verified_bundle(dest, bundle)
                return p3.CommandResult(0, "", "")
            return p3.CommandResult(0, "OK", "")

        with tempfile.TemporaryDirectory() as td:
            orch = p3.Plane3Orchestrator(runner=native_runner, sleep_fn=lambda _: None)
            rec = orch.run_wave(w5, run_id="audit-abd3-native", local_work_root=Path(td))
            self.assertEqual(rec.status, "completed")
            pulled = Path(td) / "audit-abd3-native" / "W5" / "artifacts"
            p3.verify_sha256_manifest(pulled)
            rsync_native = [c for c in cmds_native if c[:3] == ["gcloud", "storage", "rsync"]]
            self.assertEqual(len(rsync_native), 1)
            self.assertTrue(all("/parquet/" in u for u in rec.bq_loaded_uris))



    def test_a_nc1_w5_split_gold_selfcheck_vs_honest_6_contender_execution(self) -> None:
        import sys

        w5_script = p3.render_w5_visual_cdm_script("audit-anc1", formula_count=3)
        start_tag = "<<'__PY_CDM__'\n"
        end_tag = "\n__PY_CDM__"
        py_start = w5_script.index(start_tag) + len(start_tag)
        py_end = w5_script.index(end_tag, py_start)
        embedded_py = w5_script[py_start:py_end]

        def run_embedded(corpus_rows: list[dict], oracle_body: str, expected_n: str | None = None) -> tuple[subprocess.CompletedProcess[str], dict | None]:
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                fake_bin = td_path / "bin"
                fake_bin.mkdir()
                for tool in ("xelatex", "pdftoppm"):
                    tpath = fake_bin / tool
                    tpath.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                    tpath.chmod(0o755)

                stub_pkg = td_path / "stub_repo" / "cloud_experiments"
                stub_pkg.mkdir(parents=True)
                (stub_pkg / "__init__.py").write_text("", encoding="utf-8")
                (stub_pkg / "oracles_v5.py").write_text(oracle_body, encoding="utf-8")

                corpus = td_path / "corpus.jsonl"
                corpus.write_text("\n".join(json.dumps(r) for r in corpus_rows) + "\n", encoding="utf-8")
                out_json = td_path / "out.json"
                script_file = td_path / "w5_eval.py"
                script_file.write_text(embedded_py, encoding="utf-8")

                env = dict(os.environ)
                env["PYTHONPATH"] = str(td_path / "stub_repo")
                env["PATH"] = f"{fake_bin}:{env.get('PATH', '/usr/bin:/bin')}"
                proc = subprocess.run(
                    [sys.executable, str(script_file), str(out_json), expected_n or str(len(corpus_rows)), str(corpus)],
                    env=env,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                payload = json.loads(out_json.read_text(encoding="utf-8")) if out_json.is_file() else None
                return proc, payload

        oracle_stub = '''
class MathThreeTierOracle:
    def evaluate_visual_cdm(self, candidate_latex, reference_latex, *, xelatex_bin=None, pdftoppm_bin=None):
        if candidate_latex == "TRIGGER_NOT_RUN":
            return {"status": "NOT_RUN", "reason": "missing_tex", "cdm_f1": None}
        if candidate_latex == "TRIGGER_NAN":
            return {"status": "MEASURED", "cdm_f1": float("nan")}
        if candidate_latex == "BROKEN_TEX":
            return {"status": "COMPILE_ERROR", "reason": "xelatex_or_pdftoppm_failed", "cdm_f1": 0.0}
        if candidate_latex == reference_latex:
            return {"status": "MEASURED", "cdm_f1": 1.0, "precision": 1.0, "recall": 1.0, "matched_tokens": 5}
        return {"status": "MEASURED", "cdm_f1": 0.75, "precision": 0.75, "recall": 0.75, "matched_tokens": 3}
'''

        # Case 1: 3/3 gold reference_latex passes; 6 contenders mix valid, empty, None, and BROKEN_TEX -> PASSES, COMPILE_ERROR scores 0.0
        rows_ok = [
            {
                "formula_id": f"f{i}",
                "reference_latex": f"x^{i} + y_{i} = z",
                "candidates": {
                    "athena_core": f"x^{i} + y_{i} = z",
                    "clean_html": "partial_match",
                    "trafilatura": "BROKEN_TEX",
                    "readability": "",
                    "justext": None,
                    "resiliparse": "   ",
                },
            }
            for i in range(3)
        ]
        proc1, out1 = run_embedded(rows_ok, oracle_stub)
        self.assertEqual(proc1.returncode, 0, proc1.stderr)
        assert out1 is not None
        self.assertEqual(out1["gold_self_check"]["passed_count"], 3)
        self.assertEqual(out1["gold_self_check"]["non_ok_count"], 0)
        cand_eval = out1["candidate_evaluation"]
        self.assertEqual(cand_eval["total_evaluations"], 18)
        self.assertEqual(cand_eval["not_run_count"], 0)
        self.assertEqual(cand_eval["non_finite_count"], 0)
        self.assertEqual(cand_eval["compile_error_count"], 12)
        self.assertAlmostEqual(cand_eval["by_contender"]["athena_core"]["mean_cdm_f1"], 1.0)
        self.assertAlmostEqual(cand_eval["by_contender"]["clean_html"]["mean_cdm_f1"], 0.75)
        for broken_cid in ("trafilatura", "readability", "justext", "resiliparse"):
            self.assertEqual(cand_eval["by_contender"][broken_cid]["mean_cdm_f1"], 0.0)
            self.assertEqual(cand_eval["by_contender"][broken_cid]["compile_error_count"], 3)

        def _full_six(first_val: str = "x+1", other_val: str = "x+1") -> dict[str, str]:
            return {
                c: (first_val if c == "athena_core" else other_val)
                for c in ("athena_core", "clean_html", "trafilatura", "readability", "justext", "resiliparse")
            }

        # Case 2: Gold reference_latex fails compile -> MUST fail closed before Phase 2
        rows_bad_gold = [
            {"formula_id": "g0", "reference_latex": "x+1", "candidates": _full_six("x+1")},
            {"formula_id": "g1", "reference_latex": "BROKEN_TEX", "candidates": _full_six("x+1")},
            {"formula_id": "g2", "reference_latex": "y+2", "candidates": _full_six("y+2", "y+2")},
        ]
        proc2, out2 = run_embedded(rows_bad_gold, oracle_stub)
        self.assertNotEqual(proc2.returncode, 0)
        self.assertIn("gold reference_latex self-check fail-closed invariant violated", proc2.stderr)
        assert out2 is not None
        self.assertEqual(out2["gold_self_check"]["compile_error_count"], 1)
        self.assertIsNone(out2["candidate_evaluation"])

        # Case 3: Candidate NOT_RUN -> MUST fail wave closed
        rows_not_run = [
            {"formula_id": "n0", "reference_latex": "a+b", "candidates": _full_six("TRIGGER_NOT_RUN", "a+b")}
        ]
        proc3, _ = run_embedded(rows_not_run, oracle_stub)
        self.assertNotEqual(proc3.returncode, 0)
        self.assertIn("not_run=1", proc3.stderr)

        # Case 4: Candidate non-finite cdm_f1 (NaN) -> MUST fail wave closed
        rows_nan = [
            {"formula_id": "nan0", "reference_latex": "a+b", "candidates": _full_six("TRIGGER_NAN", "a+b")}
        ]
        proc4, _ = run_embedded(rows_nan, oracle_stub)
        self.assertNotEqual(proc4.returncode, 0)
        self.assertIn("non_finite=1", proc4.stderr)

        # Case 5 ([A-NC1]): Partial contender maps in wide OR long corpus MUST fail closed (never fallback to ""/0.0)
        proc_partial_wide, _ = run_embedded(
            [{"formula_id": "pw0", "reference_latex": "a+b", "candidates": {"athena_core": "a+b"}}],
            oracle_stub,
            expected_n="1",
        )
        self.assertNotEqual(proc_partial_wide.returncode, 0)
        self.assertIn("missing required contenders", proc_partial_wide.stderr)
        proc_partial_long, _ = run_embedded(
            [
                {"formula_id": "pl0", "reference_latex": "a+b", "contender_id": c, "candidate_latex": "a+b"}
                for c in ("athena_core", "clean_html")
            ],
            oracle_stub,
            expected_n="1",
        )
        self.assertNotEqual(proc_partial_long.returncode, 0)
        self.assertIn("missing required contenders", proc_partial_long.stderr)

    def test_a_nc5_systemd_run_oom_soak_does_not_abort_under_set_euo_pipefail(self) -> None:
        plans = p3.build_default_wave_plans("audit-anc5")
        for wid in ("W1", "W2"):
            script = plans[wid].remote_scripts["sut"]
            self.assertIn("cell_rc=0", script)
            self.assertEqual(script.count("|| cell_rc=$?"), 2)
            self.assertIn('"exit_code": rc', script)
            self.assertIn('"oom_killed": oom_killed', script)
            self.assertIn('"cgroup_oom_kill_count": oom_kill_count', script)

        w1 = plans["W1"].remote_scripts["sut"]
        soak_loop = w1[w1.index("# 4. 1M-page cgroups v2"):w1.index("# 5. cgroups v2 cpu.max")]

        def run_soak_sim(
            rc_128: int,
            rc_256: int,
            rc_512: int,
            *,
            ok128: str = "1",
            ok256: str = "0",
            sr128: str = "oom-kill",
            sr256: str = "timeout",
        ) -> tuple[subprocess.CompletedProcess[str], dict[str, dict]]:
            with tempfile.TemporaryDirectory() as td_str:
                td = Path(td_str)
                art = td / "artifacts"
                (art / "raw").mkdir(parents=True)
                fake_bin = td / "bin"
                fake_bin.mkdir()
                (fake_bin / "timeout").write_text("#!/usr/bin/env bash\nshift 2\nexec \"$@\"\n", encoding="utf-8")
                (fake_bin / "timeout").chmod(0o755)
                (fake_bin / "systemctl").write_text(
                    "#!/usr/bin/env bash\nprop=\"\"; unit=\"\"\n"
                    "for a in \"$@\"; do case \"$a\" in --property=*) prop=\"${a#--property=}\";; *.scope) unit=\"$a\";; esac; done\n"
                    f"if [[ \"${{1:-}}\" == \"show\" && \"$prop\" == \"Result\" ]]; then case \"$unit\" in *-128-*) echo \"{sr128}\";; *-256-*) echo \"{sr256}\";; *) echo \"success\";; esac; fi\nexit 0\n",
                    encoding="utf-8",
                )
                (fake_bin / "systemctl").chmod(0o755)
                (fake_bin / "sudo").write_text(
                    "#!/usr/bin/env bash\n"
                    "if [[ \"${1:-}\" == \"systemctl\" ]]; then exit 0; fi\n"
                    "mem=\"\"; ev=\"\"; take=0\n"
                    "for a in \"$@\"; do\n"
                    "  if [[ \"$take\" -eq 1 ]]; then ev=\"$a\"; take=2; continue; fi\n"
                    "  if [[ \"$a\" == \"_\" && \"$take\" -eq 0 ]]; then take=1; continue; fi\n"
                    "  case \"$a\" in MemoryMax=*) mem=\"${a#MemoryMax=}\";; esac\n"
                    "done\n"
                    f"case \"$mem\" in\n"
                    f"  128M) [[ -n \"$ev\" ]] && printf \"oom_kill {ok128}\n\" > \"$ev\"; echo '{{}}'; exit {rc_128};;\n"
                    f"  256M) [[ -n \"$ev\" ]] && printf \"oom_kill {ok256}\n\" > \"$ev\"; echo '{{}}'; exit {rc_256};;\n"
                    f"  512M) [[ -n \"$ev\" ]] && printf \"oom_kill 0\n\" > \"$ev\"; echo '{{}}'; exit {rc_512};;\n"
                    "esac\nexit 99\n",
                    encoding="utf-8",
                )
                (fake_bin / "sudo").chmod(0o755)
                harness = (
                    f"#!/usr/bin/env bash\nset -euo pipefail\nexport PATH=\"{fake_bin}:$PATH\"\n"
                    f"WAVE_ID=\"W1\"\nARTIFACTS_DIR=\"{art}\"\nALLOCATORS=(\"glibc\" \"jemalloc\" \"mimalloc\")\n"
                    "CGROUP_MEM_MIBS=(128 256 512)\nPER_CELL_SOAK_TIMEOUT_S=60\nLAST_MODE_A_MEM_BIN=\"/bin/true\"\n"
                    "REAL_BENCH_URL=\"https://en.wikipedia.org/wiki/HTML\"\nBENCH_HTML=\"/dev/null\"\n"
                    "resolve_allocator_so() { if [[ \"$1\" == \"glibc\" ]]; then echo \"\"; else echo \"/fake/lib$1.so\"; fi; }\n"
                    + soak_loop
                )
                proc = subprocess.run(["bash", "-c", harness], text=True, capture_output=True, check=False)
                psi_files = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted((art / "raw").glob("psi_*.json"))}
                return proc, psi_files

        proc_oom, psi_oom = run_soak_sim(137, 134, 0, ok128="1", sr128="oom-kill")
        self.assertEqual(proc_oom.returncode, 0, proc_oom.stderr)
        self.assertEqual(len(psi_oom), 9)
        for alloc in ("glibc", "jemalloc", "mimalloc"):
            self.assertEqual(psi_oom[f"psi_{alloc}_128m.json"]["exit_code"], 137)
            self.assertTrue(psi_oom[f"psi_{alloc}_128m.json"]["oom_killed"])
            self.assertFalse(psi_oom[f"psi_{alloc}_128m.json"]["timed_out"])
            self.assertEqual(psi_oom[f"psi_{alloc}_128m.json"]["exit_classification"], "cgroup_oom_kill")
            self.assertEqual(psi_oom[f"psi_{alloc}_256m.json"]["exit_code"], 134)
            self.assertTrue(psi_oom[f"psi_{alloc}_256m.json"]["oom_killed"])
            self.assertEqual(psi_oom[f"psi_{alloc}_512m.json"]["exit_code"], 0)
            self.assertFalse(psi_oom[f"psi_{alloc}_512m.json"]["oom_killed"])

        proc_disamb, psi_disamb = run_soak_sim(137, 137, 0, ok128="1", ok256="0", sr128="oom-kill", sr256="timeout")
        self.assertEqual(proc_disamb.returncode, 0, proc_disamb.stderr)
        for alloc in ("glibc", "jemalloc", "mimalloc"):
            self.assertTrue(psi_disamb[f"psi_{alloc}_128m.json"]["oom_killed"])
            self.assertFalse(psi_disamb[f"psi_{alloc}_128m.json"]["timed_out"])
            self.assertFalse(psi_disamb[f"psi_{alloc}_256m.json"]["oom_killed"])
            self.assertTrue(psi_disamb[f"psi_{alloc}_256m.json"]["timed_out"])
            self.assertEqual(psi_disamb[f"psi_{alloc}_256m.json"]["exit_classification"], "timeout_sigkill")

        proc_err, psi_err = run_soak_sim(2, 0, 0)
        self.assertEqual(proc_err.returncode, 2)
        self.assertIn("FATAL: unexpected soak failure", proc_err.stderr)
        self.assertEqual(psi_err["psi_glibc_128m.json"]["exit_code"], 2)


class Plane3Step2RegressionTests(unittest.TestCase):
    """Targeted Step-2 regressions for BOLT dir rejection, sudo timeout [A-NC5], and W5 hardening."""

    def test_bolt_resolution_rejects_directories_and_supports_bolt_llvm_bin_dir(self) -> None:
        plans = p3.build_default_wave_plans("step2-bolt")
        for wid in ("W1", "W2"):
            script = plans[wid].remote_scripts["sut"]
            self.assertIn("type -aP", script)
            self.assertIn("BOLT_LLVM_BIN_DIR", script)

        w1_s = plans["W1"].remote_scripts["sut"]
        start = w1_s.index("resolve_llvm_bolt() {")
        end = w1_s.index("bootstrap_debian13_rust_env() {")
        helpers_sh = w1_s[start:end]

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cwd_dir = td_path / "cwd"
            cwd_dir.mkdir()
            dir_path_entry = td_path / "dir_on_path"
            dir_path_entry.mkdir()
            for tool in ("llvm-bolt", "llvm-bolt-19", "merge-fdata", "merge-fdata-19"):
                (cwd_dir / tool).mkdir()
                (cwd_dir / tool).chmod(0o755)
                (dir_path_entry / tool).mkdir()
                (dir_path_entry / tool).chmod(0o755)

            fake_fallback = td_path / "fake_llvm_19"
            fake_fallback.mkdir()
            for tool in ("llvm-bolt", "merge-fdata"):
                (fake_fallback / tool).mkdir()
                (fake_fallback / tool).chmod(0o755)

            # 1. Directories in CWD, on PATH, and in BOLT_LLVM_BIN_DIR MUST NEVER match
            r_dirs = subprocess.run(
                [
                    "bash",
                    "-euo",
                    "pipefail",
                    "-c",
                    f"{helpers_sh}\nresolve_llvm_bolt\n",
                ],
                cwd=str(cwd_dir),
                env={"PATH": f"{dir_path_entry}:/usr/bin:/bin", "BOLT_LLVM_BIN_DIR": str(fake_fallback)},
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(r_dirs.returncode, 0)
            self.assertIn("FATAL:", r_dirs.stderr)

            r_dirs_fdata = subprocess.run(
                [
                    "bash",
                    "-euo",
                    "pipefail",
                    "-c",
                    f"{helpers_sh}\nresolve_merge_fdata\n",
                ],
                cwd=str(cwd_dir),
                env={"PATH": f"{dir_path_entry}:/usr/bin:/bin", "BOLT_LLVM_BIN_DIR": ""},
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(r_dirs_fdata.returncode, 0)
            self.assertIn("FATAL:", r_dirs_fdata.stderr)

            # 2. Directory first on PATH + real binary second on PATH -> skips directory, picks real file
            real_bin = td_path / "real_bin"
            real_bin.mkdir()
            for tool in ("llvm-bolt", "merge-fdata"):
                f = real_bin / tool
                f.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                f.chmod(0o755)
            r_skip = subprocess.run(
                [
                    "bash",
                    "-euo",
                    "pipefail",
                    "-c",
                    f"{helpers_sh}\nresolve_llvm_bolt\nresolve_merge_fdata\n",
                ],
                cwd=str(cwd_dir),
                env={"PATH": f"{dir_path_entry}:{real_bin}:/usr/bin:/bin", "BOLT_LLVM_BIN_DIR": ""},
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(r_skip.returncode, 0, r_skip.stderr)
            out_lines = r_skip.stdout.strip().splitlines()
            self.assertEqual(Path(out_lines[0]), real_bin / "llvm-bolt")
            self.assertEqual(Path(out_lines[1]), real_bin / "merge-fdata")

            # 3. BOLT_LLVM_BIN_DIR explicit override works when PATH has no bolt binaries
            custom_llvm = td_path / "custom_llvm"
            custom_llvm.mkdir()
            for tool in ("llvm-bolt-19", "merge-fdata-19"):
                f = custom_llvm / tool
                f.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                f.chmod(0o755)
            r_custom = subprocess.run(
                [
                    "bash",
                    "-euo",
                    "pipefail",
                    "-c",
                    f"{helpers_sh}\nresolve_llvm_bolt\nresolve_merge_fdata\n",
                ],
                cwd=str(cwd_dir),
                env={"PATH": f"{dir_path_entry}:/usr/bin:/bin", "BOLT_LLVM_BIN_DIR": f"{custom_llvm}/"},
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(r_custom.returncode, 0, r_custom.stderr)
            custom_lines = r_custom.stdout.strip().splitlines()
            self.assertEqual(Path(custom_lines[0]), custom_llvm / "llvm-bolt-19")
            self.assertEqual(Path(custom_lines[1]), custom_llvm / "merge-fdata-19")

            # 4. Empty BOLT_LLVM_BIN_DIR="" disables fallback cleanly
            r_empty = subprocess.run(
                [
                    "bash",
                    "-euo",
                    "pipefail",
                    "-c",
                    f"{helpers_sh}\nresolve_llvm_bolt\n",
                ],
                env={"PATH": "/usr/bin:/bin", "BOLT_LLVM_BIN_DIR": ""},
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(r_empty.returncode, 0)

            # 5. Explicit BOLT_LLVM_BIN_DIR overrides PATH even when PATH also contains llvm-bolt/merge-fdata,
            #    and trailing slashes + non-regular FIFO entries on PATH are handled cleanly
            fifo_dir = td_path / "fifo_on_path"
            fifo_dir.mkdir()
            os.mkfifo(fifo_dir / "llvm-bolt-19")
            (fifo_dir / "llvm-bolt-19").chmod(0o755)
            r_ovr = subprocess.run(
                [
                    "bash",
                    "-euo",
                    "pipefail",
                    "-c",
                    f"{helpers_sh}\nresolve_llvm_bolt\nresolve_merge_fdata\n",
                ],
                cwd=str(cwd_dir),
                env={"PATH": f"{fifo_dir}:{real_bin}:/usr/bin:/bin", "BOLT_LLVM_BIN_DIR": f"{custom_llvm}///"},
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(r_ovr.returncode, 0, r_ovr.stderr)
            ovr_lines = r_ovr.stdout.strip().splitlines()
            self.assertEqual(Path(ovr_lines[0]), custom_llvm / "llvm-bolt-19")
            self.assertEqual(Path(ovr_lines[1]), custom_llvm / "merge-fdata-19")

            # 6. FIFO earlier on PATH does not stop resolution from finding real binary later on PATH
            r_fifo = subprocess.run(
                [
                    "bash",
                    "-euo",
                    "pipefail",
                    "-c",
                    f"{helpers_sh}\nresolve_llvm_bolt\n",
                ],
                cwd=str(cwd_dir),
                env={"PATH": f"{fifo_dir}:{real_bin}:/usr/bin:/bin", "BOLT_LLVM_BIN_DIR": ""},
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(r_fifo.returncode, 0, r_fifo.stderr)
            self.assertEqual(Path(r_fifo.stdout.strip()), real_bin / "llvm-bolt")

    def test_anc5_sudo_timeout_privilege_inversion_and_sigterm_vs_sigkill_logging(self) -> None:
        plans = p3.build_default_wave_plans("step2-anc5")
        for wid in ("W1", "W2"):
            s = plans[wid].remote_scripts["sut"]
            self.assertNotIn('timeout "${PER_CELL_SOAK_TIMEOUT_S}" sudo', s)
            self.assertEqual(s.count('sudo timeout --kill-after=15 "${PER_CELL_SOAK_TIMEOUT_S}" systemd-run --scope'), 2)
            self.assertIn('exit_classification = "cgroup_oom_kill"', s)
            self.assertIn('exit_classification = "timeout_sigkill"', s)

        w1 = plans["W1"].remote_scripts["sut"]
        soak_loop = w1[w1.index("# 4. 1M-page cgroups v2"):w1.index("# 5. cgroups v2 cpu.max")]

        def run_case(oom_256: str, scope_256: str) -> tuple[Path, Path, Path, Path]:
            td = Path(tempfile.mkdtemp())
            art = td / "artifacts"
            (art / "raw").mkdir(parents=True)
            fake_bin = td / "bin"
            fake_bin.mkdir()
            sudo_log = td / "sudo_calls.log"
            timeout_log = td / "timeout_calls.log"
            (fake_bin / "systemctl").write_text(
                "#!/usr/bin/env bash\nprop=\"\"; unit=\"\"\n"
                "for a in \"$@\"; do case \"$a\" in --property=*) prop=\"${a#--property=}\";; *.scope) unit=\"$a\";; esac; done\n"
                f"if [[ \"${{1:-}}\" == \"show\" && \"$prop\" == \"Result\" ]]; then case \"$unit\" in *-128-*) echo \"timeout\";; *-256-*) echo \"{scope_256}\";; *) echo \"success\";; esac; fi\nexit 0\n",
                encoding="utf-8",
            )
            (fake_bin / "systemctl").chmod(0o755)
            (fake_bin / "sudo").write_text(
                "#!/usr/bin/env bash\n"
                "if [[ \"${1:-}\" == \"systemctl\" && \"${2:-}\" == \"reset-failed\" ]]; then exit 0; fi\n"
                f"echo \"$*\" >> \"{sudo_log}\"\n"
                "if [[ \"${1:-}\" != \"timeout\" ]]; then echo \"sudo expected timeout, got ${1:-}\" >&2; exit 88; fi\nexec \"$@\"\n",
                encoding="utf-8",
            )
            (fake_bin / "sudo").chmod(0o755)
            (fake_bin / "timeout").write_text(
                f"#!/usr/bin/env bash\necho \"$*\" >> \"{timeout_log}\"\nif [[ \"${{1:-}}\" != \"--kill-after=15\" ]]; then exit 89; fi\nshift 2\nexec \"$@\"\n",
                encoding="utf-8",
            )
            (fake_bin / "timeout").chmod(0o755)
            (fake_bin / "systemd-run").write_text(
                "#!/usr/bin/env bash\nmem=\"\"; ev=\"\"; take=0\n"
                "for a in \"$@\"; do\n"
                "  if [[ \"$take\" -eq 1 ]]; then ev=\"$a\"; take=2; continue; fi\n"
                "  if [[ \"$a\" == \"_\" && \"$take\" -eq 0 ]]; then take=1; continue; fi\n"
                "  case \"$a\" in MemoryMax=*) mem=\"${a#MemoryMax=}\";; esac\n"
                "done\n"
                f"case \"$mem\" in\n"
                f"  128M) [[ -n \"$ev\" ]] && printf \"oom_kill 0\n\" > \"$ev\"; echo '{{}}'; exit 124;;\n"
                f"  256M) [[ -n \"$ev\" ]] && printf \"oom_kill {oom_256}\n\" > \"$ev\"; echo '{{}}'; exit 137;;\n"
                f"  512M) [[ -n \"$ev\" ]] && printf \"oom_kill 0\n\" > \"$ev\"; echo '{{}}'; exit 0;;\n"
                "esac\nexit 97\n",
                encoding="utf-8",
            )
            (fake_bin / "systemd-run").chmod(0o755)
            harness = (
                f"#!/usr/bin/env bash\nset -euo pipefail\nexport PATH=\"{fake_bin}:$PATH\"\n"
                f"WAVE_ID=\"W1\"\nARTIFACTS_DIR=\"{art}\"\nALLOCATORS=(\"glibc\" \"jemalloc\" \"mimalloc\")\n"
                "CGROUP_MEM_MIBS=(128 256 512)\nPER_CELL_SOAK_TIMEOUT_S=60\nLAST_MODE_A_MEM_BIN=\"/bin/true\"\n"
                "REAL_BENCH_URL=\"https://en.wikipedia.org/wiki/HTML\"\nBENCH_HTML=\"/dev/null\"\n"
                "resolve_allocator_so() { if [[ \"$1\" == \"glibc\" ]]; then echo \"\"; else echo \"/fake/lib$1.so\"; fi; }\n"
                + soak_loop
            )
            proc = subprocess.run(["bash", "-c", harness], text=True, capture_output=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return td, art, sudo_log, timeout_log

        td1, art1, sudo_log, timeout_log = run_case("1", "oom-kill")
        try:
            sudo_lines = sudo_log.read_text(encoding="utf-8").splitlines()
            timeout_lines = timeout_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(sudo_lines), 9)
            self.assertEqual(len(timeout_lines), 9)
            for line in sudo_lines:
                self.assertTrue(line.startswith("timeout --kill-after=15 60 systemd-run --scope"), line)
            steps_log = (art1 / "raw" / "w1_steps.log").read_text(encoding="utf-8")
            self.assertIn("cell_rc=124 signal=SIGTERM outcome=timeout_sigterm", steps_log)
            self.assertIn("cell_rc=137 signal=SIGKILL outcome=sigkill_disambiguated", steps_log)
            self.assertIn("cell_rc=0 signal=none outcome=ok", steps_log)
            for alloc in ("glibc", "jemalloc", "mimalloc"):
                p128 = json.loads((art1 / "raw" / f"psi_{alloc}_128m.json").read_text(encoding="utf-8"))
                self.assertTrue(p128["timed_out"] and not p128["oom_killed"] and p128["timeout_sigterm"])
                p256 = json.loads((art1 / "raw" / f"psi_{alloc}_256m.json").read_text(encoding="utf-8"))
                self.assertTrue(not p256["timed_out"] and p256["oom_killed"] and p256["cgroup_oom_kill_count"] == 1)
                self.assertEqual(p256["exit_classification"], "cgroup_oom_kill")
                p512 = json.loads((art1 / "raw" / f"psi_{alloc}_512m.json").read_text(encoding="utf-8"))
                self.assertTrue(not p512["timed_out"] and not p512["oom_killed"] and p512["exit_signal"] is None)
        finally:
            shutil.rmtree(td1, ignore_errors=True)

        td2, art2, _, _ = run_case("0", "timeout")
        try:
            for alloc in ("glibc", "jemalloc", "mimalloc"):
                p256_to = json.loads((art2 / "raw" / f"psi_{alloc}_256m.json").read_text(encoding="utf-8"))
                self.assertTrue(p256_to["timed_out"] and not p256_to["oom_killed"])
                self.assertEqual(p256_to["cgroup_oom_kill_count"], 0)
                self.assertEqual(p256_to["exit_classification"], "timeout_sigkill")
        finally:
            shutil.rmtree(td2, ignore_errors=True)

    def test_w5_hardening_wide_and_long_120x6_expected_n_validation_types_and_rfc8259_json(self) -> None:
        import sys

        for bad_n in (0, -1, -120, True, 1.9, "bad", None):
            with self.assertRaises(p3.SpecValidationError):
                p3.render_w5_visual_cdm_script("step2-w5-bad", formula_count=bad_n)  # type: ignore[arg-type]

        w5_script = p3.render_w5_visual_cdm_script("step2-w5", formula_count=120)
        start_tag = "<<'__PY_CDM__'\n"
        end_tag = "\n__PY_CDM__"
        py_start = w5_script.index(start_tag) + len(start_tag)
        py_end = w5_script.index(end_tag, py_start)
        embedded_py = w5_script[py_start:py_end]

        def _reject_nan_const(tok: str):
            raise ValueError(f"Non-RFC-8259 JSON constant forbidden: {tok}")

        def run_embedded(
            corpus_rows: list[dict],
            oracle_body: str,
            expected_n_arg: str,
        ) -> tuple[subprocess.CompletedProcess[str], dict | None]:
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                fake_bin = td_path / "bin"
                fake_bin.mkdir()
                for tool in ("xelatex", "pdftoppm"):
                    tpath = fake_bin / tool
                    tpath.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                    tpath.chmod(0o755)
                stub_pkg = td_path / "stub_repo" / "cloud_experiments"
                stub_pkg.mkdir(parents=True)
                (stub_pkg / "__init__.py").write_text("", encoding="utf-8")
                (stub_pkg / "oracles_v5.py").write_text(oracle_body, encoding="utf-8")
                corpus = td_path / "corpus.jsonl"
                corpus.write_text("\n".join(json.dumps(r) for r in corpus_rows) + "\n", encoding="utf-8")
                out_json = td_path / "out.json"
                script_file = td_path / "w5_eval.py"
                script_file.write_text(embedded_py, encoding="utf-8")
                env = dict(os.environ)
                env["PYTHONPATH"] = str(td_path / "stub_repo")
                env["PATH"] = f"{fake_bin}:{env.get('PATH', '/usr/bin:/bin')}"
                proc = subprocess.run(
                    [sys.executable, str(script_file), str(out_json), expected_n_arg, str(corpus)],
                    env=env,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                payload = None
                if out_json.is_file():
                    payload = json.loads(out_json.read_text(encoding="utf-8"), parse_constant=_reject_nan_const)
                return proc, payload

        oracle_stub = """
class MathThreeTierOracle:
    def evaluate_visual_cdm(self, candidate_latex, reference_latex, *, xelatex_bin=None, pdftoppm_bin=None):
        if candidate_latex == "GOLD_NAN_PREC":
            return {"status": "MEASURED", "cdm_f1": 1.0, "precision": float("nan"), "recall": 1.0}
        if candidate_latex == "GOLD_OOB_F1":
            return {"status": "MEASURED", "cdm_f1": 1.05, "precision": 1.0, "recall": 1.0}
        if candidate_latex == "CAND_OOB_PREC":
            return {"status": "MEASURED", "cdm_f1": 0.9, "precision": 1.2, "recall": 0.8}
        if candidate_latex == "CAND_NEG_REC":
            return {"status": "MEASURED", "cdm_f1": 0.9, "precision": 0.9, "recall": -0.1}
        if candidate_latex == "CAND_INF":
            return {"status": "MEASURED", "cdm_f1": float("inf"), "precision": float("-inf")}
        if candidate_latex == "CAND_BOOL_PREC":
            return {"status": "MEASURED", "cdm_f1": 0.8, "precision": True}
        if candidate_latex == reference_latex:
            return {"status": "MEASURED", "cdm_f1": 1.0, "precision": 1.0, "recall": 1.0}
        return {"status": "MEASURED", "cdm_f1": 0.5, "precision": 0.5, "recall": 0.5}
"""
        contenders = ("athena_core", "clean_html", "trafilatura", "readability", "justext", "resiliparse")

        # 1. Wide format 120 rows -> 720 evaluations
        wide_120 = [
            {
                "formula_id": f"w_{i}",
                "reference_latex": f"x_{{{i}}}",
                "candidates": {c: (f"x_{{{i}}}" if c == "athena_core" else "other") for c in contenders},
            }
            for i in range(120)
        ]
        p_wide, out_wide = run_embedded(wide_120, oracle_stub, "120")
        self.assertEqual(p_wide.returncode, 0, p_wide.stderr)
        assert out_wide is not None
        self.assertEqual(out_wide["corpus_format"], "wide")
        self.assertEqual(out_wide["gold_self_check"]["passed_count"], 120)
        self.assertEqual(out_wide["candidate_evaluation"]["total_evaluations"], 720)

        # 2. Long format 125 formulas x 6 contenders (750 rows, contender-major ordering) with expected_n=120 -> 720 evaluations!
        long_rows_contender_major = [
            {
                "formula_id": f"l_{i}",
                "reference_latex": f"y_{{{i}}}",
                "contender_id": cid,
                "candidate_latex": (f"y_{{{i}}}" if cid == "athena_core" else (None if cid == "justext" else "other")),
            }
            for cid in contenders
            for i in range(125)
        ]
        p_long, out_long = run_embedded(long_rows_contender_major, oracle_stub, "120")
        self.assertEqual(p_long.returncode, 0, p_long.stderr)
        assert out_long is not None
        self.assertEqual(out_long["corpus_format"], "long")
        self.assertEqual(out_long["gold_self_check"]["formula_count"], 120)
        self.assertEqual(out_long["gold_self_check"]["passed_count"], 120)
        self.assertEqual(out_long["candidate_evaluation"]["total_evaluations"], 720)
        for cid in contenders:
            self.assertEqual(out_long["candidate_evaluation"]["by_contender"][cid]["formula_count"], 120)
        self.assertAlmostEqual(out_long["candidate_evaluation"]["by_contender"]["athena_core"]["mean_cdm_f1"], 1.0)
        self.assertAlmostEqual(out_long["candidate_evaluation"]["by_contender"]["justext"]["mean_cdm_f1"], 0.0)
        self.assertEqual(out_long["candidate_evaluation"]["by_contender"]["justext"]["compile_error_count"], 120)

        # 3. Long format with 12 rows (2 distinct formulas x 6 contenders) MUST fail when expected_n=6
        p_short_long, _ = run_embedded(
            [r for r in long_rows_contender_major if r["formula_id"] in ("l_0", "l_1")],
            oracle_stub,
            "6",
        )
        self.assertNotEqual(p_short_long.returncode, 0)
        self.assertIn("distinct formulas", p_short_long.stderr)

        # 4. expected_n <= 0 fails closed
        for bad_arg in ("0", "-1"):
            p_bad_n, _ = run_embedded(wide_120[:2], oracle_stub, bad_arg)
            self.assertNotEqual(p_bad_n.returncode, 0)
            self.assertIn("expected_n must be > 0", p_bad_n.stderr)

        def _six(first_key: str = "athena_core", first_val: str | object = "x", other_val: str = "x") -> dict:
            out_m: dict = {first_key: first_val}
            for c in contenders:
                if c != first_key.strip():
                    out_m[c] = other_val
            return out_m

        # 5. Non-(str|None) inputs rejected (bool, int, list, dict)
        for bad_val in (True, False, 123, ["x"], {"k": "v"}):
            p_bad_ref, _ = run_embedded(
                [{"formula_id": "badref", "reference_latex": bad_val, "candidates": _six()}],
                oracle_stub,
                "1",
            )
            self.assertNotEqual(p_bad_ref.returncode, 0)
            p_bad_cand, _ = run_embedded(
                [{"formula_id": "badcand", "reference_latex": "x", "candidates": _six("athena_core", bad_val)}],
                oracle_stub,
                "1",
            )
            self.assertNotEqual(p_bad_cand.returncode, 0)

        # 6. Out-of-bounds & NaN/Inf precision/recall/cdm_f1 in BOTH Phase 1 and Phase 2 fail closed AND produce valid RFC 8259 JSON
        for gold_bad_tok in ("GOLD_NAN_PREC", "GOLD_OOB_F1"):
            p_g, out_g = run_embedded(
                [{"formula_id": "gbad", "reference_latex": gold_bad_tok, "candidates": _six()}],
                oracle_stub,
                "1",
            )
            self.assertNotEqual(p_g.returncode, 0)
            assert out_g is not None
            self.assertIsNone(out_g["candidate_evaluation"])
            self.assertEqual(out_g["gold_self_check"]["invalid_metric_count"], 1)

        for cand_bad_tok in ("CAND_OOB_PREC", "CAND_NEG_REC", "CAND_INF", "CAND_BOOL_PREC"):
            p_c, out_c = run_embedded(
                [{"formula_id": "cbad", "reference_latex": "x+y", "candidates": _six("athena_core", cand_bad_tok, "x+y")}],
                oracle_stub,
                "1",
            )
            self.assertNotEqual(p_c.returncode, 0)
            assert out_c is not None
            self.assertEqual(out_c["candidate_evaluation"]["non_finite_count"], 1)
            self.assertEqual(out_c["candidate_evaluation"]["fatal_count"], 1)

        # 7. Wide contender key whitespace trimming, duplicate trimmed key rejection, -0.0 normalization, and anti-spoof
        spoof_oracle = """
class MathThreeTierOracle:
    def evaluate_visual_cdm(self, candidate_latex, reference_latex, *, xelatex_bin=None, pdftoppm_bin=None):
        f1 = -0.0 if candidate_latex == "NEG_ZERO" else 1.0
        return {
            "status": "MEASURED",
            "cdm_f1": f1,
            "precision": -0.0 if candidate_latex == "NEG_ZERO" else 1.0,
            "recall": 1.0,
            "formula_id": "SPOOF_FID",
            "contender_id": "SPOOF_CID",
        }
"""
        p_trim, out_trim = run_embedded(
            [{"formula_id": "real_fid", "reference_latex": "x+1", "candidates": _six(" athena_core ", "NEG_ZERO")}],
            spoof_oracle,
            "1",
        )
        self.assertEqual(p_trim.returncode, 0, p_trim.stderr)
        assert out_trim is not None
        self.assertEqual(out_trim["gold_self_check"]["results"][0]["formula_id"], "real_fid")
        first_cand = out_trim["candidate_evaluation"]["results"][0]
        self.assertEqual(first_cand["formula_id"], "real_fid")
        self.assertEqual(first_cand["contender_id"], "athena_core")
        self.assertEqual(math.copysign(1.0, first_cand["cdm_f1"]), 1.0)
        self.assertEqual(math.copysign(1.0, first_cand["precision"]), 1.0)

        dup_map = _six()
        dup_map[" athena_core "] = "b"
        p_dup_trim, _ = run_embedded(
            [{"formula_id": "dup_trim", "reference_latex": "x+1", "candidates": dup_map}],
            spoof_oracle,
            "1",
        )
        self.assertNotEqual(p_dup_trim.returncode, 0)

        p_gfail, out_gfail = run_embedded(
            [{"formula_id": "g_fail", "reference_latex": "GOLD_NAN_PREC", "candidates": _six()}],
            oracle_stub,
            "1",
        )
        self.assertNotEqual(p_gfail.returncode, 0)
        assert out_gfail is not None
        self.assertEqual(out_gfail["corpus_format"], "wide")


class Plane3FOrch01AndW6Tests(unittest.TestCase):
    """Verify F-ORCH-01 orchestrator security hardening and Wave W6 real Linux verification."""

    def test_f_orch_01_host_key_lssd_rustup_tls_auth_and_quarantine(self) -> None:
        kh = Path("/tmp/test-run-kh/iap_known_hosts")
        ssh_cmd = p3.build_iap_ssh_command(
            "athena-w1", "true", zone="us-central1-c",
            project_id=p3.AUTHORIZED_PROJECT_ID, known_hosts_file=kh,
        )
        scp_cmd = p3.build_iap_scp_command(
            "/a", "/b", zone="us-central1-c",
            project_id=p3.AUTHORIZED_PROJECT_ID, known_hosts_file=kh,
        )
        for cmd in (ssh_cmd, scp_cmd):
            joined = " ".join(cmd)
            self.assertNotIn("strict-host-key-checking=no", joined)
            self.assertIn("-oStrictHostKeyChecking=accept-new", joined)
            self.assertIn(f"-oUserKnownHostsFile={kh}", joined)

        plans = p3.build_default_wave_plans("forch01-audit", c4a_zone="us-central1-a")
        self.assertEqual(plans["W4"].vms[0].zone, "us-central1-a")
        self.assertEqual(plans["W6"].vms[0].machine_type, "c4-standard-16-lssd")
        self.assertEqual(sum(v.vcpus for v in plans["W6"].vms), 16)

        for wid, plan in plans.items():
            for role, script in plan.remote_scripts.items():
                self.assertNotIn("0777", script, f"{wid}:{role} leaked chmod 0777")
                if "RUSTUP_VERSION=" in script:
                    self.assertIn('RUSTUP_VERSION="1.29.1"', script)
                    self.assertIn("sha256sum -c -", script)
                    self.assertNotIn("sh.rustup.rs", script)
                self.assertNotIn("athena-plane3-", script, f"{wid}:{role} has predictable token fallback")

        for wid in ("W3", "W4"):
            sut_s = plans[wid].remote_scripts["sut"]
            lg_s = plans[wid].remote_scripts["loadgen"]
            self.assertIn('ATHENA_MCP_MAX_INFLIGHT="64"', sut_s)
            self.assertIn("sut_ca.pem", sut_s)
            self.assertIn("--ca-pem", sut_s)
            self.assertIn('SUT_URL="https://', lg_s)
            self.assertIn('SUT_MCP_URL="https://', lg_s)
            self.assertIn('SUT_CA_PEM_PATH="${SUT_CA_PEM_PATH}"', lg_s)
            self.assertIn('ATHENA_L03_AUTH_TOKEN="${MCP_AUTH_TOKEN}"', lg_s)
            self.assertIn("--timeout-s 60", lg_s)

        w5_s = plans["W5"].remote_scripts["cdm"]
        self.assertIn("w5_f_oracles_01_validation.json", w5_s)
        self.assertIn('"kpsewhich", "-var-value=openin_any"', w5_s)
        self.assertIn('"kpsewhich", "-var-value=openout_any"', w5_s)
        self.assertIn("MathThreeTierOracle", w5_s)

        w6_s = plans["W6"].remote_scripts["sut"]
        for needle in (
            "g19_11",
            "1.100.0",
            'CARGO_TARGET_DIR="/mnt/lssd/test_target_new"',
            "mode_b_pool",
            "--budget-clock thread_cpu",
            "50000 100000",
            "--isolate-arms",
            "legal_acq_c9.py",
            "20261124",
            "memory.events",
            "emit_sha256_manifest",
        ):
            self.assertIn(needle, w6_s)

        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            fake_runner = lambda cmd, env=None, timeout_s=60.0: p3.CommandResult(0, "", "")
            orch = p3.Plane3Orchestrator(dry_run=True, runner=fake_runner)
            receipt = orch.run_wave(
                plans["W3"], run_id="forch01-dry", local_work_root=td,
                upload_to_gcs=False, load_to_bq=False,
            )
            self.assertEqual(receipt.status, "dry_run")
            cmds_joined = "\n".join(" ".join(c) if isinstance(c, (list, tuple)) else str(c) for c in receipt.commands_recorded)
            self.assertIn(".athena_l03_token", cmds_joined)
            self.assertIn("athena_sut_ca.pem", cmds_joined)
            self.assertIn("iap_known_hosts", cmds_joined)
            self.assertNotIn("strict-host-key-checking=no", cmds_joined)
            self.assertFalse((td / "forch01-dry" / "W3" / "scripts" / ".athena_l03_token_W3").exists())

        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            poison = [True]

            def mock_runner(cmd: list[str], env: dict[str, str] | None = None, timeout_s: float = 60.0) -> p3.CommandResult:
                joined = " ".join(cmd)
                if "instances" in cmd and "list" in cmd:
                    return p3.CommandResult(0, "[]", "")
                if "compute" in cmd and "scp" in cmd and "athena_artifacts/*" in joined:
                    dest = Path(cmd[-2])
                    (dest / "raw").mkdir(parents=True, exist_ok=True)
                    payload = b"verified-content\n"
                    (dest / "raw" / "probe.txt").write_bytes(payload)
                    digest = ("0" * 64) if poison[0] else hashlib.sha256(payload).hexdigest()
                    (dest / "SHA256SUMS.txt").write_text(f"{digest}  raw/probe.txt\n", encoding="utf-8")
                return p3.CommandResult(0, "", "")

            orch = p3.Plane3Orchestrator(dry_run=False, runner=mock_runner)
            with self.assertRaises(RuntimeError):
                orch.run_wave(plans["W5"], run_id="poison-test", local_work_root=td, upload_to_gcs=False, load_to_bq=False)
            w_bad = td / "poison-test" / "W5"
            self.assertFalse((w_bad / "artifacts" / "raw" / "probe.txt").exists())
            self.assertFalse((w_bad / ".quarantine_W5").exists())
            self.assertEqual(json.loads((w_bad / "receipt_W5.json").read_text(encoding="utf-8"))["status"], "failed")

            poison[0] = False
            ok_rcpt = orch.run_wave(plans["W5"], run_id="valid-test", local_work_root=td, upload_to_gcs=False, load_to_bq=False)
            w_ok = td / "valid-test" / "W5"
            self.assertEqual(ok_rcpt.status, "completed")
            self.assertTrue((w_ok / "artifacts" / "raw" / "probe.txt").exists())
            self.assertFalse((w_ok / ".quarantine_W5").exists())
            self.assertIn("raw/probe.txt", ok_rcpt.verified_artifacts)

    def test_w6_cli_plan_and_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc_plan = p3.main([
                    "--run-id", "w6-cli-check", "--waves", "W6", "--print-plan-json",
                ])
            self.assertEqual(rc_plan, 0)
            pj = json.loads(out_buf.getvalue())
            self.assertEqual(list(pj.keys()), ["W6"])
            self.assertEqual(pj["W6"]["vms"][0]["machine_type"], "c4-standard-16-lssd")

            dry_buf = io.StringIO()
            with redirect_stdout(dry_buf):
                rc_dry = p3.main([
                    "--run-id", "w6-dry-check", "--work-root", str(td),
                    "--waves", "W6", "--dry-run",
                ])
            self.assertEqual(rc_dry, 0)
            dj = json.loads(dry_buf.getvalue())
            self.assertTrue(dj["dry_run"])
            waves = dj["waves"]
            wave_ids = list(waves.keys()) if isinstance(waves, dict) else [w["wave_id"] for w in waves]
            self.assertEqual(wave_ids, ["W6"])


    def test_debian13_no_python3_pyarrow_and_loadgen_rust_bootstrap(self) -> None:
        plans = p3.build_default_wave_plans("deb13-pkg-check")
        for wid, plan in plans.items():
            for role, script in plan.remote_scripts.items():
                self.assertNotIn(
                    "python3-pyarrow",
                    script,
                    f"{wid}:{role} must not reference non-existent Debian 13 apt package python3-pyarrow",
                )
        for wid in ("W3", "W4"):
            lg_s = plans[wid].remote_scripts["loadgen"]
            self.assertIn("bootstrap_debian13_rust_env", lg_s)
            self.assertIn("cargo fetch --locked", lg_s)
            self.assertIn("ensure_service_probe_bin", lg_s)
        for wid in ("W1", "W2", "W3", "W4", "W6"):
            sut_s = plans[wid].remote_scripts["sut"]
            self.assertIn("mktemp -d /tmp/athena_rustup_init.XXXXXX", sut_s)
            self.assertIn('_rustup_bin="${_rustup_dir}/rustup-init"', sut_s)
        for wid in ("W3", "W4"):
            sut_s = plans[wid].remote_scripts["sut"]
            self.assertIn('cat > "${TLS_DIR}/mcp_tls_proxy.py" <<\'__PY_TLS_PROXY__\'', sut_s)
            self.assertIn("backlog=1024", sut_s)
            self.assertIn("ulimit -n 65536", sut_s)
            self.assertIn('ATHENA_MCP_HEADER_TIMEOUT_MS="15000"', sut_s)
            self.assertIn("write_eof", sut_s)
        w6_s = plans["W6"].remote_scripts["sut"]
        self.assertIn("AthenaCloudBenchModeBPoolSelfTest/2", w6_s)
        self.assertIn("stream1_accounting", w6_s)
        self.assertIn("stream2_accounting", w6_s)
        self.assertIn('s1.get("hard_watchdog_timeouts"', w6_s)
        self.assertIn('s2.get("soft_budget_exceeded_records"', w6_s)
        import json as _json, re as _re, subprocess as _sp, sys as _sys, tempfile as _tf
        m_w6 = _re.search(
            r"<<'__PY_W6_MB__'\n(.*?)\n__PY_W6_MB__",
            w6_s,
            flags=_re.DOTALL,
        )
        self.assertIsNotNone(m_w6)
        w6_py = m_w6.group(1)
        compile(w6_py, "<__PY_W6_MB__>", "exec")
        fixture = {
            "schema": "AthenaCloudBenchModeBPoolSelfTest/2",
            "status": "PASS",
            "stream1_accounting": {
                "budget_clock": "thread_cpu",
                "hard_watchdog_timeouts": 1,
                "quarantined_records": 1,
            },
            "stream2_accounting": {
                "budget_clock": "thread_cpu",
                "quarantined_records": 1,
                "soft_budget_exceeded_records": 1,
            },
            "records": [{"budget_clock": "thread_cpu"}],
        }
        with _tf.TemporaryDirectory() as td:
            fp = Path(td) / "w6_mb.json"
            fp.write_text(_json.dumps(fixture), encoding="utf-8")
            res = _sp.run([_sys.executable, "-B", "-", str(fp)], input=w6_py, text=True, capture_output=True)
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            lg_s = plans[wid].remote_scripts["loadgen"]
            self.assertIn("ulimit -n 65536", lg_s)
        self.assertIn("python3-venv", w6_s)
        self.assertIn("brotli==1.2.1", w6_s)
        self.assertIn("zstandard==0.25.0", w6_s)
        self.assertIn('W6_C9_VENV="/mnt/lssd/w6_c9_venv"', w6_s)
        self.assertIn("w6_corpus_manifest.json", w6_s)
        self.assertIn("memory.pressure", w6_s)
        self.assertIn("memory.peak", w6_s)
        self.assertIn("cpu.stat", w6_s)
        self.assertIn("cpu.pressure", w6_s)
        self.assertIn("w6_soak_frames.bin", w6_s)
        self.assertIn("src_immutability_receipt.json", w6_s)
        self.assertNotIn("W6 Corpus", w6_s)
        self.assertIn("athena_w6_soak_", w6_s)
        self.assertIn("cgroup.procs", w6_s)
        self.assertIn("memory.max", w6_s)
        self.assertIn("memory.swap.max", w6_s)
        self.assertIn("direct_cgroup_v2_leaf", w6_s)
        w5_s = plans["W5"].remote_scripts["cdm"]
        self.assertIn("min(12,", w5_s)
        self.assertIn("-halt-on-error", w5_s)
        self.assertIn("openin_restricted_in_diag", w5_s)
        self.assertIn("not reading from", w5_s)
        self.assertIn("src_immutability_receipt.json", w5_s)
        for wid, plan in plans.items():
            for role, script in plan.remote_scripts.items():
                for line in script.splitlines():
                    if "<<'" in line:
                        self.assertNotIn(
                            "</dev/null",
                            line,
                            f"{wid}:{role} heredoc stdin must not be overridden by </dev/null: {line}",
                        )



class Plane3V6RustWaveAndCloudRunTests(unittest.TestCase):
    """Comprehensive v6 wave-plan, bash -n, ast.parse, zero-toy-fallback, and Cloud Run W5v6 tests."""

    @staticmethod
    def _extract_embedded_python_blocks(script: str) -> list[tuple[str, str]]:
        return [
            (m.group(1), m.group(2))
            for m in re.finditer(r"<<'(__PY_[A-Z0-9_]+__)'\n(.*?)\n\1", script, re.DOTALL)
        ]

    def test_v6_wave_plans_quotas_machine_types_labels_and_delete_termination(self) -> None:
        # Preserve all existing v5 wave plans 100% intact
        v5 = p3.build_default_wave_plans("v5-preserve-01")
        self.assertEqual(set(v5.keys()), {"W1", "W2", "W3", "W4", "W5", "W6"})

        gce_v6 = p3.build_v6_gce_wave_plans("v6-test-01", zone="us-central1-a", c4a_zone="us-central1-b")
        self.assertEqual(set(gce_v6.keys()), {"W1v6", "W2v6", "W2b_v6", "W3v6", "W4v6"})

        all_v6 = p3.build_v6_wave_plans("v6-test-01", zone="us-central1-a", c4a_zone="us-central1-b")
        self.assertEqual(set(all_v6.keys()), {"W1v6", "W2v6", "W2b_v6", "W3v6", "W4v6", "W5v6"})
        self.assertIsInstance(all_v6["W5v6"], p3.CloudRunWavePlan)

        # W1v6: c4-standard-16-lssd x86_64
        q1 = p3.validate_wave_quotas(gce_v6["W1v6"])
        self.assertEqual(q1["total_vcpus"], 16)
        self.assertEqual(q1["c4_vcpus"], 16)
        cmd_w1 = p3.build_vm_create_command(gce_v6["W1v6"].vms[0])
        self.assertIn("--machine-type=c4-standard-16-lssd", cmd_w1)
        self.assertIn("--image-family=debian-13", cmd_w1)
        self.assertIn("--performance-monitoring-unit=standard", cmd_w1)
        self.assertIn("--threads-per-core=1", cmd_w1)
        self.assertIn("--turbo-mode=ALL_CORE_MAX", cmd_w1)

        # W2v6: c4a-standard-16-lssd ARM64 Axion (MUST omit --threads-per-core & --turbo-mode)
        q2 = p3.validate_wave_quotas(gce_v6["W2v6"])
        self.assertEqual(q2["total_vcpus"], 16)
        self.assertEqual(q2["c4a_vcpus"], 16)
        cmd_w2 = p3.build_vm_create_command(gce_v6["W2v6"].vms[0])
        self.assertIn("--machine-type=c4a-standard-16-lssd", cmd_w2)
        self.assertIn("--image-family=debian-13-arm64", cmd_w2)
        self.assertIn("--performance-monitoring-unit=standard", cmd_w2)
        self.assertFalse(any(a.startswith("--threads-per-core") for a in cmd_w2))
        self.assertFalse(any(a.startswith("--turbo-mode") for a in cmd_w2))

        # W2b_v6: n4-standard-16 x86_64 (no LSSD, omits --turbo-mode)
        q2b = p3.validate_wave_quotas(gce_v6["W2b_v6"])
        self.assertEqual(q2b["total_vcpus"], 16)
        self.assertEqual(q2b["n4_vcpus"], 16)
        self.assertEqual(q2b["total_lssd_gb"], 0)
        cmd_w2b = p3.build_vm_create_command(gce_v6["W2b_v6"].vms[0])
        self.assertIn("--machine-type=n4-standard-16", cmd_w2b)
        self.assertIn("--image-family=debian-13", cmd_w2b)
        self.assertFalse(any(a.startswith("--turbo-mode") for a in cmd_w2b))

        # W3v6 & W4v6: 2-VM VPC separated (32/32 vCPU, 200/500 GB HDB)
        for wid, sut_type in (("W3v6", "c4-standard-16-lssd"), ("W4v6", "c4a-standard-16-lssd")):
            plan = gce_v6[wid]
            q = p3.validate_wave_quotas(plan)
            self.assertEqual(q["total_vcpus"], 32)
            self.assertEqual(q["n4_vcpus"], 16)
            self.assertEqual(q["total_hdb_gb"], 200)
            self.assertTrue(plan.requires_two_vm_vpc)
            roles = {vm.role: vm for vm in plan.vms}
            self.assertEqual(roles["loadgen"].machine_type, "n4-standard-16")
            self.assertEqual(roles["sut"].machine_type, sut_type)

        # Every v6 GCE VM MUST carry required suite=athena-v6 labels and DELETE termination action
        for wid, plan in gce_v6.items():
            for vm in plan.vms:
                cmd = p3.build_vm_create_command(vm)
                self.assertIn("--instance-termination-action=DELETE", cmd, f"{wid}/{vm.name}")
                self.assertIn("--no-service-account", cmd, f"{wid}/{vm.name}")
                self.assertIn("--no-scopes", cmd, f"{wid}/{vm.name}")
                self.assertIn("--no-address", cmd, f"{wid}/{vm.name}")
                self.assertIn("--boot-disk-type=hyperdisk-balanced", cmd, f"{wid}/{vm.name}")
                self.assertFalse(any(a.startswith("--local-ssd") for a in cmd))
                self.assertFalse(any("SPOT" in a or "preemptible" in a for a in cmd))
                label_arg = next((a for a in cmd if a.startswith("--labels=")), "")
                self.assertTrue(
                    label_arg.startswith("--labels=suite=athena-v6,plane=plane3,datacloud=antigravity,"),
                    f"Unexpected labels for {wid}/{vm.name}: {label_arg}",
                )

    def test_v6_all_gce_scripts_pass_bash_n_and_embedded_python_ast_parse(self) -> None:
        gce_v6 = p3.build_v6_gce_wave_plans("v6-syntax-01")
        checked_scripts = 0
        checked_py_blocks = 0
        for wid, plan in gce_v6.items():
            for role, script in plan.remote_scripts.items():
                proc = subprocess.run(
                    ["bash", "-n"],
                    input=script,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"bash -n failed for {wid}/{role}: {proc.stderr}",
                )
                checked_scripts += 1

                # Debian 13 has no python3-pyarrow apt package; embedded scripts stay stdlib-only
                self.assertNotIn("python3-pyarrow", script)
                self.assertIn("unzip", script)

                py_blocks = self._extract_embedded_python_blocks(script)
                self.assertGreaterEqual(
                    len(py_blocks),
                    1,
                    f"Expected embedded Python verification blocks in {wid}/{role}",
                )
                for tag, code in py_blocks:
                    try:
                        ast.parse(code)
                    except SyntaxError as exc:
                        self.fail(f"ast.parse failed for {wid}/{role} ({tag}): {exc}")
                    checked_py_blocks += 1

        self.assertEqual(checked_scripts, 7)
        self.assertGreaterEqual(checked_py_blocks, 15)

    def test_v6_w1_w2_w2b_zero_toy_fallback_and_full_matrix_invariants(self) -> None:
        gce_v6 = p3.build_v6_gce_wave_plans("v6-matrix-01")
        for wid in ("W1v6", "W2v6", "W2b_v6"):
            script = gce_v6[wid].remote_scripts["sut"]
            # Strict zero toy-fallback invariants
            self.assertNotIn("<!doctype html>", script.lower())
            self.assertNotIn("sample_article.html", script)
            self.assertNotIn("HyperText Markup Language", script)
            self.assertIn('"toy_fallback_allowed": false', script)
            self.assertIn("cc_warc_10k", script)
            self.assertIn("wikimedia_full", script)
            self.assertIn("SAMPLE_DOCS=1000", script)
            self.assertIn('b"PAR1"', script)

            # Rust binaries, PGO + BOLT, toolchains 1.99.1 vs 1.100.0, hardware PMU
            self.assertIn("athena-harness", script)
            self.assertIn("athena-oracles", script)
            self.assertIn("perf stat", script)
            self.assertIn("rust_1_99_1", script)
            self.assertIn("rust_1_100_0", script)
            self.assertIn("-Cprofile-generate=", script)
            self.assertIn("-Cprofile-use=", script)
            self.assertIn("resolve_llvm_bolt", script)
            self.assertIn("resolve_merge_fdata", script)

            # All 4 compile-time allocators for FAF_end
            for feat in ("alloc-system", "alloc-jemalloc", "alloc-mimalloc", "alloc-snmalloc"):
                self.assertIn(feat, script)
            self.assertIn("system_glibc:alloc-system", script)

            # Direct kernel cgroups v2 PSI (memory.pressure, memory.peak, memory.events) at 128/256/512 + CPUQuota=50%
            self.assertIn("CGROUP_MEM_MIBS=(128 256 512)", script)
            self.assertIn("memory.pressure", script)
            self.assertIn("memory.peak", script)
            self.assertIn("memory.events", script)
            self.assertIn("memory.swap.max", script)
            self.assertIn("50000 100000", script)
            self.assertIn("CPUQuota=50%", script)

            # Safe workdir fallback for non-LSSD W2b_v6 (n4-standard-16)
            self.assertIn('WORK_ROOT="/var/tmp/athena_v6_work"', script)

            # Receipts & integrity
            self.assertIn("src_immutability_receipt.json", script)
            self.assertIn("emit_sha256_manifest", script)

        # Reject undersampled corpus (< 1,000 real docs)
        with self.assertRaises(p3.SpecValidationError):
            p3.render_w1v6_x86_c4_script("v6-bad-n", sample_docs=100)

    def test_v6_w3_w4_pure_rust_loadgen_wan_mcp_c2_c8_c9_invariants(self) -> None:
        gce_v6 = p3.build_v6_gce_wave_plans("v6-net-01")
        for wid in ("W3v6", "W4v6"):
            sut = gce_v6[wid].remote_scripts["sut"]
            lg = gce_v6[wid].remote_scripts["loadgen"]

            # Zero Python cloud_suites_v5 loadgen fallback
            self.assertNotIn("cloud_suites_v5.py", lg)
            self.assertIn("-p athena-loadgen", lg)
            self.assertIn("athena-loadgen", sut)

            # Open-loop 200k C2 (Poisson + Hawkes paired SingleFlight survival)
            self.assertIn("C2_ARRIVALS=200000", lg)
            self.assertIn("suite-c2", lg)
            self.assertIn("--hawkes", lg)
            self.assertIn("network_samples_c2_poisson.parquet", lg)
            self.assertIn("network_samples_c2_hawkes.parquet", lg)

            # protocol-matrix (H1/H2/QUIC-H3, aws-lc-rs vs ring, 304, Accept: text/markdown)
            self.assertIn("protocol-matrix", lg)
            self.assertIn("network_samples_protocol_matrix.parquet", lg)
            self.assertIn("aws_lc_rs_vs_ring", lg)
            self.assertIn("accept_text_markdown", lg)

            # tc-netem WAN 1ms / 40ms / 180ms + SUT-filtered tc prio + trap cleanup
            self.assertIn("wan_1ms|delay 1ms", lg)
            self.assertIn("wan_40ms|delay 40ms", lg)
            self.assertIn("wan_180ms|delay 180ms", lg)
            self.assertIn("tc filter add dev", lg)
            self.assertIn("tso off gso off", lg)
            self.assertIn("trap cleanup_tc EXIT", lg)

            # suite-c7 (MCP 1..512 sessions), suite-c8, suite-c9 zero-bypass
            self.assertIn("MCP_SESSIONS=(1 4 16 64 128 256 512)", lg)
            self.assertIn("suite-c7", lg)
            self.assertIn("suite-c8", lg)
            self.assertIn("suite-c9", lg)
            self.assertIn("global_gated_host_packet_count", lg)
            self.assertIn("global_ssrf_egress_count", lg)
            self.assertIn("src_immutability_receipt.json", sut)
            self.assertIn("src_immutability_receipt.json", lg)
            self.assertIn("emit_sha256_manifest", sut)
            self.assertIn("emit_sha256_manifest", lg)

        with self.assertRaises(p3.SpecValidationError):
            p3.render_w3v6_loadgen_script("v6-bad-c2", c2_arrivals=10_000)

    def test_v6_w5v6_cloudrun_plan_teardown_commands_and_driver_lifecycle(self) -> None:
        plan = p3.build_w5v6_cloudrun_plan("v6-cr-01")
        self.assertEqual(plan.wave_id, "W5v6")
        self.assertEqual(
            plan.image_uri,
            "us-central1-docker.pkg.dev/athena-core-research-261017/athena-v6/worker:w5v6",
        )

        # Direct VPC Egress deploy command
        dv_cmd = list(plan.commands["deploy_direct_vpc"])
        self.assertIn("--network=athena-research", dv_cmd)
        self.assertIn("--subnet=athena-research-us", dv_cmd)
        self.assertIn("--vpc-egress=all-traffic", dv_cmd)
        self.assertIn("--no-allow-unauthenticated", dv_cmd)
        self.assertIn(
            "--labels=suite=athena-v6,plane=plane3,datacloud=antigravity,wave=w5v6,egress=direct-vpc",
            dv_cmd,
        )

        # Default egress deploy command
        df_cmd = list(plan.commands["deploy_default_egress"])
        self.assertIn("--clear-network", df_cmd)
        self.assertIn("--no-allow-unauthenticated", df_cmd)
        self.assertFalse(any(a.startswith("--network=") for a in df_cmd))
        self.assertIn(
            "--labels=suite=athena-v6,plane=plane3,datacloud=antigravity,wave=w5v6,egress=default",
            df_cmd,
        )

        # Teardown commands (both Cloud Run services + AR image + AR repo)
        del_dv = list(plan.commands["delete_direct_vpc"])
        del_df = list(plan.commands["delete_default_egress"])
        del_img = list(plan.commands["delete_ar_image"])
        del_repo = list(plan.commands["delete_ar_repo"])
        self.assertEqual(del_dv[:4], ["gcloud", "run", "services", "delete"])
        self.assertIn("--region=us-central1", del_dv)
        self.assertEqual(del_df[:4], ["gcloud", "run", "services", "delete"])
        self.assertEqual(del_img[:5], ["gcloud", "artifacts", "docker", "images", "delete"])
        self.assertIn("--delete-tags", del_img)
        self.assertEqual(del_repo[:4], ["gcloud", "artifacts", "repositories", "delete"])
        self.assertIn("athena-v6", del_repo)

        # Validation rejects wrong project / wrong VPC / bad egress mode
        with self.assertRaises(p3.SpecValidationError):
            p3.build_cloudrun_deploy_command(
                "athena-w5v6-bad",
                egress_mode="direct_vpc",
                network="wrong-vpc",
            )
        with self.assertRaises(p3.SpecValidationError):
            p3.build_cloudrun_deploy_command(
                "athena-w5v6-bad",
                egress_mode="invalid_mode",
            )

        # Dynamically import run_cloudrun_w5v6.py and exercise full lifecycle + teardown + orphan guard
        repo_root = Path(__file__).resolve().parent.parent
        driver_script = repo_root / "athena-bench-rs" / "scripts" / "run_cloudrun_w5v6.py"
        self.assertTrue(driver_script.is_file(), f"Missing {driver_script}")
        spec = importlib.util.spec_from_file_location("run_cloudrun_w5v6_testmod", driver_script)
        assert spec is not None and spec.loader is not None
        cr_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cr_mod)

        env = cr_mod.build_w5v6_gcloud_env({"CLOUDSDK_METRICS_ENVIRONMENT": ""})
        self.assertEqual(env["CLOUDSDK_METRICS_ENVIRONMENT"], "antigravity datacloud.antigravity")

        def make_fake_runner(*, orphan_services: list[dict] | None = None):
            def _runner(cmd, timeout_s=600.0, allow_fail=False, recorded=None):
                cmd_list = list(cmd)
                if recorded is not None:
                    recorded.append(cmd_list)
                if cmd_list[:4] == ["gcloud", "run", "services", "describe"]:
                    svc = cmd_list[4]
                    return p3.CommandResult(0, f"https://{svc}-uc.a.run.app\n", "")
                if cmd_list[:3] == ["gcloud", "auth", "print-identity-token"]:
                    return p3.CommandResult(0, "fake-id-token-never-logged\n", "")
                if cmd_list[:4] == ["gcloud", "run", "services", "list"]:
                    return p3.CommandResult(0, json.dumps(orphan_services or []), "")
                if cmd_list[:4] == ["gcloud", "artifacts", "repositories", "list"]:
                    return p3.CommandResult(0, "[]", "")
                return p3.CommandResult(0, "", "")

            return _runner

        call_counts: dict[str, int] = {}

        def fake_probe(url: str, headers: dict[str, str], timeout_s: float):
            self.assertTrue(headers.get("Authorization", "").startswith("Bearer "))
            host = url.split("/")[2]
            idx = call_counts.get(host, 0)
            call_counts[host] = idx + 1
            is_cold = idx == 0
            is_direct_vpc = "directvpc" in host
            wall_ms = (210.0 if is_direct_vpc else 165.0) if is_cold else (18.5 if is_direct_vpc else 12.2)
            return (
                200,
                wall_ms,
                {
                    "status": "ok",
                    "cold_start": is_cold,
                    "worker_cpu_us": 4200,
                    "rss_kib": 18432,
                    "egress_probe_ms": 9.4 if is_direct_vpc else 6.1,
                },
            )

        # 1. Full happy path -> measurements + delta + 0-orphan teardown + SHA256SUMS.txt + zero token leak
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "w5v6_out"
            receipt = cr_mod.run_w5v6_cloudrun_benchmark(
                run_id="v6-cr-sim",
                repo_root=repo_root,
                out_dir=out_dir,
                warm_requests=5,
                cli_runner=make_fake_runner(),
                http_probe=fake_probe,
            )
            self.assertTrue(receipt["zero_orphans_verified"])
            self.assertEqual(len(receipt["teardown"]["services_deleted"]), 2)
            self.assertTrue(receipt["teardown"]["ar_image_deleted"])
            self.assertTrue(receipt["teardown"]["ar_repo_deleted"])
            self.assertIn("direct_vpc", receipt["measurements"])
            self.assertIn("default", receipt["measurements"])
            self.assertGreater(receipt["measurements"]["direct_vpc"]["cold_start_ms"], 100.0)
            self.assertGreater(
                receipt["measurements"]["direct_vpc"]["billing"]["projected_1m_req_cloud_nat_usd"],
                0.0,
            )
            self.assertEqual(
                receipt["measurements"]["default"]["billing"]["projected_1m_req_cloud_nat_usd"],
                0.0,
            )
            # Token MUST NEVER appear in persisted telemetry JSON
            raw_receipt = (out_dir / "w5v6_cloudrun_telemetry.json").read_text(encoding="utf-8")
            self.assertNotIn("fake-id-token-never-logged", raw_receipt)
            verified = p3.verify_sha256_manifest(out_dir)
            self.assertIn("w5v6_cloudrun_telemetry.json", verified)

        # 2. Failure mid-probe MUST STILL tear down both Cloud Run services + AR image & repo
        recorded_fail: list[list[str]] = []

        def failing_probe(url: str, headers: dict[str, str], timeout_s: float):
            raise RuntimeError("simulated Cloud Run probe failure")

        def tracking_runner(cmd, timeout_s=600.0, allow_fail=False, recorded=None):
            res = make_fake_runner()(cmd, timeout_s, allow_fail, recorded)
            recorded_fail.append(list(cmd))
            return res

        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(RuntimeError):
                cr_mod.run_w5v6_cloudrun_benchmark(
                    run_id="v6-cr-fail",
                    repo_root=repo_root,
                    out_dir=Path(td) / "fail_out",
                    warm_requests=2,
                    cli_runner=tracking_runner,
                    http_probe=failing_probe,
                )
        self.assertTrue(
            any(c[:4] == ["gcloud", "run", "services", "delete"] for c in recorded_fail)
        )
        self.assertTrue(
            any(c[:5] == ["gcloud", "artifacts", "docker", "images", "delete"] for c in recorded_fail)
        )
        self.assertTrue(
            any(c[:4] == ["gcloud", "artifacts", "repositories", "delete"] for c in recorded_fail)
        )

        # 3. Lingering orphan Cloud Run service after teardown MUST fail closed
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(RuntimeError):
                cr_mod.run_w5v6_cloudrun_benchmark(
                    run_id="v6-cr-orphan",
                    repo_root=repo_root,
                    out_dir=Path(td) / "orphan_out",
                    warm_requests=2,
                    cli_runner=make_fake_runner(
                        orphan_services=[{"metadata": {"name": "athena-w5v6-directvpc-v6-cr-orphan"}}]
                    ),
                    http_probe=fake_probe,
                )

        # 4. Dry-run executes cleanly without live GCP calls
        with tempfile.TemporaryDirectory() as td:
            dry = cr_mod.run_w5v6_cloudrun_benchmark(
                run_id="v6-cr-dry",
                repo_root=repo_root,
                out_dir=Path(td) / "dry_out",
                dry_run=True,
            )
            self.assertTrue(dry["dry_run"])
            self.assertTrue(any(c[:3] == ["gcloud", "run", "deploy"] for c in dry["commands_recorded"]))
            self.assertTrue(any(c[:4] == ["gcloud", "run", "services", "delete"] for c in dry["commands_recorded"]))

    def test_v6_dockerfile_cloudrun_structure_and_cli_integration(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        dockerfile = repo_root / "athena-bench-rs" / "deploy" / "Dockerfile.cloudrun"
        worker_rs = repo_root / "athena-bench-rs" / "deploy" / "cloudrun_worker.rs"
        self.assertTrue(dockerfile.is_file(), f"Missing {dockerfile}")
        self.assertTrue(worker_rs.is_file(), f"Missing {worker_rs}")

        df_txt = dockerfile.read_text(encoding="utf-8")
        self.assertIn("rust:1.99.1-slim-trixie", df_txt)
        self.assertIn("debian:trixie-slim", df_txt)
        self.assertIn("AS builder", df_txt)
        self.assertIn("AS runtime", df_txt)
        self.assertIn("USER 10001:10001", df_txt)
        self.assertIn("EXPOSE 8080", df_txt)
        self.assertIn("HEALTHCHECK", df_txt)
        self.assertIn("--healthcheck", df_txt)
        self.assertIn('ENTRYPOINT ["/usr/local/bin/athena-cloudrun-worker"]', df_txt)
        self.assertIn("build-essential pkg-config cmake clang unzip", df_txt)

        rs_txt = worker_rs.read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", rs_txt)
        self.assertIn('"/health"', rs_txt)
        self.assertIn('"/bench"', rs_txt)
        self.assertIn("is_forbidden_ssrf_ip", rs_txt)
        self.assertIn("metadata.google.internal", rs_txt)

        # CLI --print-plan-json supports all 6 v6 waves cleanly
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = p3.main(
                [
                    "--run-id",
                    "v6-cli-plan",
                    "--waves",
                    "W1v6,W2v6,W2b_v6,W3v6,W4v6,W5v6",
                    "--print-plan-json",
                ]
            )
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(set(parsed.keys()), {"W1v6", "W2v6", "W2b_v6", "W3v6", "W4v6", "W5v6"})
        self.assertEqual(parsed["W5v6"]["wave_type"], "cloud_run")
        for wid in ("W1v6", "W2v6", "W2b_v6", "W3v6", "W4v6"):
            for cmd in parsed[wid]["create_commands"]:
                self.assertIn("--instance-termination-action=DELETE", cmd)
                self.assertTrue(
                    any(
                        a.startswith("--labels=suite=athena-v6,plane=plane3,datacloud=antigravity,")
                        for a in cmd
                    )
                )

        # Plane3Orchestrator dry-run campaign executes all 5 GCE v6 waves sequentially
        with tempfile.TemporaryDirectory() as td:
            orch = p3.Plane3Orchestrator(dry_run=True)
            summary = orch.run_campaign(
                run_id="v6-dry-camp",
                wave_ids=("W1v6", "W2v6", "W2b_v6", "W3v6", "W4v6"),
                local_work_root=Path(td),
                ensure_wave0=False,
            )
            self.assertEqual(
                [w["wave_id"] for w in summary["waves"]],
                ["W1v6", "W2v6", "W2b_v6", "W3v6", "W4v6"],
            )
            self.assertTrue(all(w["status"] == "dry_run" for w in summary["waves"]))


    def test_v6_embedded_python_runtime_validators_and_win_cli_routing(self) -> None:
        gce = p3.build_v6_gce_wave_plans("v6-rt-unit")
        w1_script = gce["W1v6"].remote_scripts["sut"]
        w3_sut = gce["W3v6"].remote_scripts["sut"]
        w3_lg = gce["W3v6"].remote_scripts["loadgen"]

        def _extract(script: str, tag: str) -> str:
            m = re.search(rf"<<'{tag}'\n(.*?)\n{tag}", script, re.DOTALL)
            self.assertIsNotNone(m, f"Missing embedded Python heredoc {tag}")
            return m.group(1)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)

            # 1. __PY_V6_CORPUS__: rejects empty dir (zero toy fallback) and succeeds on valid stratified PAR1 shards
            corpus_code = _extract(w1_script, "__PY_V6_CORPUS__")
            empty_dir = tmp / "empty"
            empty_dir.mkdir()
            p_empty = subprocess.run(
                [sys.executable, "-", str(empty_dir), "1000", str(tmp / "c_fail.json"), str(tmp / "flat_fail")],
                input=corpus_code,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(p_empty.returncode, 0)
            self.assertIn("zero toy fallback", p_empty.stderr.lower())

            staged = tmp / "staged"
            (staged / "cc_warc_10k").mkdir(parents=True)
            (staged / "wikimedia_full").mkdir(parents=True)
            par1_blob = b"PAR1" + (b"\x00" * 4096) + b"PAR1"
            (staged / "cc_warc_10k" / "part-00000.parquet").write_bytes(par1_blob)
            (staged / "wikimedia_full" / "part-00000.parquet").write_bytes(par1_blob)
            (staged / "corpus_manifest_v6.json").write_text(
                json.dumps(
                    {
                        "datasets": {
                            "cc_warc_10k": {"total_docs": 600, "truncated_count": 0},
                            "wikimedia_full": {"total_docs": 400, "truncated_count": 0},
                        }
                    }
                ),
                encoding="utf-8",
            )
            c_out = tmp / "c_ok.json"
            flat_ok = tmp / "flat_ok"
            p_ok = subprocess.run(
                [sys.executable, "-", str(staged), "1000", str(c_out), str(flat_ok)],
                input=corpus_code,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            crec = json.loads(c_out.read_text(encoding="utf-8"))
            self.assertEqual(crec["stratified_cc_wiki_docs"], 1000)
            self.assertFalse(crec["toy_fallback_allowed"])
            flat_links = sorted(p.name for p in flat_ok.iterdir())
            self.assertEqual(
                flat_links,
                ["0000_cc_warc_10k_part-00000.parquet", "0001_wikimedia_full_part-00000.parquet"],
            )

            # 2. __PY_V6_PSI__: disambiguates cgroup OOM-kill (rc=137 + oom_kill=1) vs timeout (rc=137 + oom_kill=0)
            psi_code = _extract(w1_script, "__PY_V6_PSI__")
            ev_oom = tmp / "ev_oom.txt"
            ev_to = tmp / "ev_to.txt"
            psi_f = tmp / "psi.txt"
            pk_f = tmp / "pk.txt"
            cpu_f = tmp / "cpu.txt"
            ev_oom.write_text("high 5\nmax 2\noom 1\noom_kill 1\n", encoding="utf-8")
            ev_to.write_text("high 0\nmax 0\noom 0\noom_kill 0\n", encoding="utf-8")
            psi_f.write_text(
                "some avg10=1.20 avg60=0.40 avg300=0.10 total=25000\n"
                "full avg10=0.30 avg60=0.10 avg300=0.02 total=9000\n",
                encoding="utf-8",
            )
            pk_f.write_text(str(128 * 1024 * 1024), encoding="utf-8")
            cpu_f.write_text("usage_usec 400000\nnr_throttled 12\n", encoding="utf-8")

            psi_oom_out = tmp / "psi_oom.json"
            r_oom = subprocess.run(
                [sys.executable, "-", str(psi_oom_out), "jemalloc", "alloc-jemalloc", "128", "137", str(ev_oom), str(psi_f), str(pk_f), str(cpu_f)],
                input=psi_code,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(r_oom.returncode, 0, r_oom.stderr)
            d_oom = json.loads(psi_oom_out.read_text(encoding="utf-8"))
            self.assertTrue(d_oom["oom_killed"])
            self.assertFalse(d_oom["timed_out"])

            psi_to_out = tmp / "psi_to.json"
            r_to = subprocess.run(
                [sys.executable, "-", str(psi_to_out), "snmalloc", "alloc-snmalloc", "256", "137", str(ev_to), str(psi_f), str(pk_f), str(cpu_f)],
                input=psi_code,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(r_to.returncode, 0, r_to.stderr)
            d_to = json.loads(psi_to_out.read_text(encoding="utf-8"))
            self.assertFalse(d_to["oom_killed"])
            self.assertTrue(d_to["timed_out"])

            # 3. __PY_V6_NET_VERIFY__: fails closed if C9 gated_host_packet_count > 0, passes when == 0
            net_code = _extract(w3_lg, "__PY_V6_NET_VERIFY__")
            art = tmp / "art"
            (art / "parquet").mkdir(parents=True)
            (art / "raw").mkdir(parents=True)
            (art / "parquet" / "network_samples_c9.parquet").write_bytes(b"PAR1" + b"\x00" * 32 + b"PAR1")
            (art / "raw" / "suite_c8.json").write_text(json.dumps({"passed": True}), encoding="utf-8")
            (art / "raw" / "suite_c9.json").write_text(
                json.dumps({"all_passed": True, "global_gated_host_packet_count": 1, "global_ssrf_egress_count": 0}),
                encoding="utf-8",
            )
            r_bad_c9 = subprocess.run([sys.executable, "-", str(art)], input=net_code, text=True, capture_output=True, check=False)
            self.assertNotEqual(r_bad_c9.returncode, 0)

            (art / "raw" / "suite_c9.json").write_text(
                json.dumps({"all_passed": True, "global_gated_host_packet_count": 0, "global_ssrf_egress_count": 0}),
                encoding="utf-8",
            )
            r_ok_c9 = subprocess.run([sys.executable, "-", str(art)], input=net_code, text=True, capture_output=True, check=False)
            self.assertEqual(r_ok_c9.returncode, 0, r_ok_c9.stderr)

            # 4. __PY_V6_MCP_HTTP__: preserves literal CRLF HTTP delimiters
            mcp_code = _extract(w3_sut, "__PY_V6_MCP_HTTP__")
            self.assertIn(r'b"\r\n\r\n"', mcp_code)

            # 5. run_cloudrun_w5v6.load_cli_runner_and_ssl routes through run_plane3_wave_win.run_cli when present
            repo_root = Path(__file__).resolve().parent.parent
            driver_script = repo_root / "athena-bench-rs" / "scripts" / "run_cloudrun_w5v6.py"
            spec = importlib.util.spec_from_file_location("run_cloudrun_w5v6_route_test", driver_script)
            assert spec is not None and spec.loader is not None
            cr_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cr_mod)

            fake_drv_dir = tmp / "fake_drv"
            fake_drv_dir.mkdir()
            (fake_drv_dir / "run_plane3_wave_win.py").write_text(
                "import ssl\n"
                "from cloud_experiments.plane3_gcp_orchestrator import CommandResult\n"
                "_HTTP_SSL_CTX = ssl.create_default_context()\n"
                "CALLS = []\n"
                "def run_cli(cmd, *, timeout_s=600.0, allow_fail=False, recorded=None):\n"
                "    CALLS.append(list(cmd))\n"
                "    if recorded is not None:\n"
                "        recorded.append(list(cmd))\n"
                "    return CommandResult(0, 'ok', '')\n",
                encoding="utf-8",
            )
            saved_mod = sys.modules.pop("run_plane3_wave_win", None)
            try:
                runner, _ctx, backend = cr_mod.load_cli_runner_and_ssl(fake_drv_dir)
                self.assertEqual(backend, "run_plane3_wave_win.run_cli")
                rec_cmds: list[list[str]] = []
                res = runner(["gcloud", "version"], 30.0, False, rec_cmds)
                self.assertEqual(res.returncode, 0)
                self.assertEqual(rec_cmds, [["gcloud", "version"]])
            finally:
                sys.modules.pop("run_plane3_wave_win", None)
                if saved_mod is not None:
                    sys.modules["run_plane3_wave_win"] = saved_mod
                if str(fake_drv_dir) in sys.path:
                    sys.path.remove(str(fake_drv_dir))


    def test_v6_plane_id_matches_vm_host_arch_coherence_across_all_waves(self) -> None:
        """Every v6 GCE VM script's PLANE_ID MUST satisfy athena-schema check_plane_arch_coherence."""

        def _assert_plane_arch_coherence(plane_id: str, norm_arch: str, ctx: str) -> None:
            expects_arm64 = any(
                tok in plane_id
                for tok in ("mac_m1", "orbstack_linux_arm64", "arm64", "aarch64", "c4a")
            )
            expects_x86_64 = (
                "x86_64" in plane_id
                or "amd64" in plane_id
                or ("gcp_c4_" in plane_id and "c4a" not in plane_id)
                or plane_id.endswith("gcp_c4")
                or "gcp_n4" in plane_id
            )
            if expects_arm64:
                self.assertEqual(
                    norm_arch,
                    "arm64",
                    f"{ctx}: plane_id={plane_id!r} expects arm64 but VM arch is {norm_arch!r}",
                )
            if expects_x86_64:
                self.assertEqual(
                    norm_arch,
                    "x86_64",
                    f"{ctx}: plane_id={plane_id!r} expects x86_64 but VM arch is {norm_arch!r}",
                )

        gce_v6 = p3.build_v6_gce_wave_plans("v6-coherence-01")
        checked = 0
        for wid, plan in gce_v6.items():
            for vm in plan.vms:
                script = plan.remote_scripts[vm.role]
                m = re.search(r'^PLANE_ID=[\'"]?([a-z0-9_-]+)[\'"]?$', script, re.MULTILINE)
                self.assertIsNotNone(m, f"Missing PLANE_ID assignment in {wid}/{vm.role}")
                plane_id = m.group(1)
                expected_arch = "arm64" if vm.image_family == "debian-13-arm64" else "x86_64"
                self.assertEqual(vm.arch, expected_arch, f"VM catalog arch mismatch for {wid}/{vm.role}")
                _assert_plane_arch_coherence(plane_id, expected_arch, f"{wid}/{vm.role} ({vm.machine_type})")
                checked += 1

        self.assertEqual(checked, 7)

        # Explicitly verify W4v6 & W3v6 Load-Gen (n4-standard-16 x86_64) use x86_64-coherent plane_id
        # while recording exact sut_arch & sut_plane_id in *_loadgen_plan.json
        w4_lg = gce_v6["W4v6"].remote_scripts["loadgen"]
        self.assertIn("PLANE_ID=plane3_gcp_n4_x86_64", w4_lg)
        self.assertIn('"sut_arch": "arm64"', w4_lg)
        self.assertIn('"sut_plane_id": "plane3_gcp_c4a_arm64"', w4_lg)
        self.assertIn("vpc_sut_arm64_mcp_v6_", w4_lg)

        w3_lg = gce_v6["W3v6"].remote_scripts["loadgen"]
        self.assertIn("PLANE_ID=plane3_gcp_n4_x86_64", w3_lg)
        self.assertIn('"sut_arch": "x86_64"', w3_lg)
        self.assertIn('"sut_plane_id": "plane3_gcp_c4_x86_64"', w3_lg)
        self.assertIn("vpc_sut_x86_64_mcp_v6_", w3_lg)

    def test_v6_w5v6_orphan_verification_fails_closed_on_list_errors_and_bad_json(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        driver_script = repo_root / "athena-bench-rs" / "scripts" / "run_cloudrun_w5v6.py"
        spec = importlib.util.spec_from_file_location("run_cloudrun_w5v6_failclosed_test", driver_script)
        assert spec is not None and spec.loader is not None
        cr_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cr_mod)

        def fake_probe(url: str, headers: dict[str, str], timeout_s: float):
            return (
                200,
                25.0,
                {
                    "status": "ok",
                    "cold_start": True,
                    "worker_cpu_us": 2000,
                    "rss_kib": 16384,
                    "egress_probe_ms": 5.0,
                },
            )

        cases = [
            ("run_list_rc1", p3.CommandResult(1, "", "API unavailable"), p3.CommandResult(0, "[]", "")),
            ("run_list_bad_json", p3.CommandResult(0, "not-json", ""), p3.CommandResult(0, "[]", "")),
            ("run_list_non_list", p3.CommandResult(0, "{}", ""), p3.CommandResult(0, "[]", "")),
            ("ar_list_rc1", p3.CommandResult(0, "[]", ""), p3.CommandResult(1, "", "permission denied")),
            ("ar_list_bad_json", p3.CommandResult(0, "[]", ""), p3.CommandResult(0, "not-json", "")),
            ("ar_list_non_list", p3.CommandResult(0, "[]", ""), p3.CommandResult(0, "{}", "")),
        ]

        for idx, (label, run_list_res, ar_list_res) in enumerate(cases):
            with self.subTest(case=label):
                def _runner(cmd, timeout_s=600.0, allow_fail=False, recorded=None, _r=run_list_res, _a=ar_list_res):
                    cmd_list = list(cmd)
                    if recorded is not None:
                        recorded.append(cmd_list)
                    if cmd_list[:4] == ["gcloud", "run", "services", "describe"]:
                        return p3.CommandResult(0, f"https://{cmd_list[4]}-uc.a.run.app\n", "")
                    if cmd_list[:3] == ["gcloud", "auth", "print-identity-token"]:
                        return p3.CommandResult(0, "tok-secret\n", "")
                    if cmd_list[:4] == ["gcloud", "run", "services", "list"]:
                        return _r
                    if cmd_list[:4] == ["gcloud", "artifacts", "repositories", "list"]:
                        return _a
                    return p3.CommandResult(0, "", "")

                with tempfile.TemporaryDirectory() as td:
                    with self.assertRaises(RuntimeError) as ctx:
                        cr_mod.run_w5v6_cloudrun_benchmark(
                            run_id=f"v6-fc-{idx}",
                            repo_root=repo_root,
                            out_dir=Path(td) / "out",
                            warm_requests=1,
                            cli_runner=_runner,
                            http_probe=fake_probe,
                        )
                    self.assertIn("Failed to verify zero orphan", str(ctx.exception))

        # Dry-run MUST NOT falsely claim zero_orphans_verified == True
        with tempfile.TemporaryDirectory() as td:
            dry = cr_mod.run_w5v6_cloudrun_benchmark(
                run_id="v6-dry-honest",
                repo_root=repo_root,
                out_dir=Path(td) / "dry",
                dry_run=True,
            )
            self.assertFalse(dry["zero_orphans_verified"])


if __name__ == "__main__":
    unittest.main()
