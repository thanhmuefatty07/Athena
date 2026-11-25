"""Unit & failure-injection tests for cloud_experiments/plane3_gcp_orchestrator.py."""

from __future__ import annotations

import hashlib
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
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
        self.assertEqual(set(plans.keys()), {"W1", "W2", "W3", "W4", "W5"})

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
        self.assertNotIn("llvm-bolt", w2_s)
        self.assertIn("llvm-bolt", plans["W1"].remote_scripts["sut"])
        self.assertIn("-Cprofile-generate=", w2_s)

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
                any(c[:3] == ["gcloud", "compute", "ssh"] and any("tar -xzf /tmp/athena_repo.tar.gz" in a for a in c) for c in cmds)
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

        # 2. x86_64-only llvm-bolt (W1 includes llvm-bolt & .fdata guard; W2 ARM64 excludes it)
        self.assertIn("llvm-bolt", w1_script)
        self.assertIn("llvm-bolt", w1_script)
        self.assertIn("--instrument", w1_script)
        self.assertIn(".fdata", w1_script)
        self.assertNotIn("llvm-bolt", w2_script)
        self.assertNotIn("perf2bolt", w2_script)
        self.assertNotIn("bolt_opt", w2_script)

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

        # W5 dependencies & fail-closed status guard (incl. COMPILE_ERROR and NOT_RUN)
        w5_script = waves["W5"].remote_scripts["cdm"]
        for pkg in ("python3-html5lib", "python3-regex", "python3-lxml", "lmodern"):
            self.assertIn(pkg, w5_script)
        self.assertIn("COMPILE_ERROR", w5_script)
        self.assertIn("NOT_RUN", w5_script)
        self.assertIn("Visual CDM fail-closed invariant violated: non_ok=", w5_script)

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
        self.assertEqual(checked, 7)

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

if __name__ == "__main__":
    unittest.main()
