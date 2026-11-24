"""Unit & failure-injection tests for cloud_experiments/plane3_gcp_orchestrator.py."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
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
            "mode-a-cpu-mem",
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
        for needle in ("neoverse-v2", "+lse", "1.99.1", "1.100.0", "llvm-bolt --instrument", "MemorySwapMax=0", "7200"):
            self.assertIn(needle, w2_script, f"Missing {needle!r} in W2 script")

        for wid in ("W3", "W4"):
            lg_script = plans[wid].remote_scripts["loadgen"]
            for needle in ("ens4", "200000", "1000000", "hawkes", "poisson", "512", "gemodel", "tbf", "180ms", "tls13", "dns_saturation", "ip netns", "happy_eyeballs"):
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
                        files["parquet/runs_v5.parquet"] = b"PAR1runsPAR1"
                        files["parquet/macroblock_timings_v5.parquet"] = b"PAR1macroPAR1"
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
                    json.dumps([{"name": p3.ROUTER_NAME, "nats": [{"name": p3.NAT_NAME}]}]),
                    "",
                )
            if cmd[:4] == ["gcloud", "compute", "firewall-rules", "list"]:
                return p3.CommandResult(
                    0,
                    json.dumps([{"name": p3.FIREWALL_LOADGEN_TO_SUT}, {"name": p3.FIREWALL_SUT_TO_LOADGEN}]),
                    "",
                )
            if cmd[:4] == ["gcloud", "storage", "buckets", "list"]:
                return p3.CommandResult(0, json.dumps([{"name": "athena-bench-evidence-261017"}]), "")
            if cmd[0] == "bq" and "show" in cmd and "--label" not in cmd:
                return p3.CommandResult(0, '{"id":"exists"}', "")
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
                        "parquet/runs_v5.parquet": b"PAR1rPAR1",
                        "parquet/macroblock_timings_v5.parquet": b"PAR1mPAR1",
                        "parquet/page_observations_v5.parquet": b"PAR1pPAR1",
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
        self.assertIn("llvm-bolt", w2_s)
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
                        "parquet/runs_v5.parquet": b"PAR1rPAR1",
                        "parquet/page_observations_v5.parquet": b"PAR1pPAR1",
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


if __name__ == "__main__":
    unittest.main()
