"""Comprehensive unit, cryptographic, concurrency & live local TLS loopback tests for Suite C9.1-C9.8."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import io
import gzip
import ipaddress
import json
import math
import threading
import time
import zlib
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import unittest

from cloud_experiments import legal_acq_c9 as c9


class Ed25519AndRfc9421Tests(unittest.TestCase):
    def test_rfc8032_section_7_1_official_test_vectors(self) -> None:
        # RFC 8032 Section 7.1 TEST 1 (empty message)
        seed1 = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        )
        expected_pub1 = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
        expected_sig1 = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        kp1 = c9.Ed25519KeyPair.from_seed(seed1)
        self.assertEqual(kp1.public_key, expected_pub1)
        sig1 = kp1.sign(b"")
        self.assertEqual(sig1, expected_sig1)
        self.assertTrue(c9.ed25519_verify(expected_pub1, b"", sig1))
        self.assertFalse(c9.ed25519_verify(expected_pub1, b"x", sig1))

        # RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        seed2 = bytes.fromhex(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
        )
        expected_pub2 = bytes.fromhex(
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        )
        expected_sig2 = bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )
        kp2 = c9.Ed25519KeyPair.from_seed(seed2)
        self.assertEqual(kp2.public_key, expected_pub2)
        sig2 = kp2.sign(b"\x72")
        self.assertEqual(sig2, expected_sig2)
        self.assertTrue(c9.ed25519_verify(expected_pub2, b"\x72", sig2))

        # Bit-flip rejection and non-canonical S >= L malleability rejection
        bad_sig = bytearray(sig2)
        bad_sig[0] ^= 0x01
        self.assertFalse(c9.ed25519_verify(expected_pub2, b"\x72", bytes(bad_sig)))
        non_canonical = sig2[:32] + (c9._ED_L + 1).to_bytes(32, "little")
        self.assertFalse(c9.ed25519_verify(expected_pub2, b"\x72", non_canonical))

    def test_rfc9421_signing_verification_and_error_paths(self) -> None:
        kp = c9.Ed25519KeyPair.from_seed(b"\x11" * 32)
        hdrs = c9.sign_rfc9421_web_bot_auth(
            keypair=kp,
            method="GET",
            authority="api.c9.test",
            target_uri="https://api.c9.test/v1/data",
            signature_agent_url="https://bot-directory.c9.test/.well-known/http-message-signatures-directory",
            created=1_700_000_000,
            ttl_s=300,
            nonce="unit-nonce-1",
        )
        seen: set[str] = set()
        jwks = {kp.keyid: kp.public_key}

        ok, reason = c9.verify_rfc9421_web_bot_auth(
            method="GET",
            authority="api.c9.test",
            target_uri="https://api.c9.test/v1/data",
            headers=hdrs,
            jwks_by_keyid=jwks,
            seen_nonces=seen,
            now_ts=1_700_000_050,
        )
        self.assertTrue(ok, reason)

        # Replay fails
        ok_rep, reason_rep = c9.verify_rfc9421_web_bot_auth(
            method="GET",
            authority="api.c9.test",
            target_uri="https://api.c9.test/v1/data",
            headers=hdrs,
            jwks_by_keyid=jwks,
            seen_nonces=seen,
            now_ts=1_700_000_051,
        )
        self.assertFalse(ok_rep)
        self.assertEqual(reason_rep, "replayed_or_missing_nonce")

        # Expired fails
        ok_exp, reason_exp = c9.verify_rfc9421_web_bot_auth(
            method="GET",
            authority="api.c9.test",
            target_uri="https://api.c9.test/v1/data",
            headers=hdrs,
            jwks_by_keyid=jwks,
            seen_nonces=set(),
            now_ts=1_700_000_400,
        )
        self.assertFalse(ok_exp)
        self.assertEqual(reason_exp, "expired_or_future_signature")

        # Unknown keyid fails
        ok_kid, reason_kid = c9.verify_rfc9421_web_bot_auth(
            method="GET",
            authority="api.c9.test",
            target_uri="https://api.c9.test/v1/data",
            headers=hdrs,
            jwks_by_keyid={},
            seen_nonces=set(),
            now_ts=1_700_000_050,
        )
        self.assertFalse(ok_kid)
        self.assertEqual(reason_kid, "unknown_keyid")


class UnitEdgeCaseTests(unittest.TestCase):
    def test_robots_rfc9309_edge_cases(self) -> None:
        raw = (
            b"User-Agent: AlphaBot\n"
            b"User-Agent: AthenaLegalBot\n"
            b"Disallow: /a/b\n"
            b"Allow: /a/b/c\n"
            b"Disallow: /same\n"
            b"Allow: /same\n"
            b"Content-Signal: search=yes, ai-input=no, ai-train=no\n"
        )
        pol = c9.RobotsTxtPolicy.from_http_response(200, raw)
        self.assertFalse(pol.is_allowed("/a/b/x", "AthenaLegalBot/5.0"))
        self.assertTrue(pol.is_allowed("/a/b/c/x", "AthenaLegalBot/5.0"))
        self.assertTrue(pol.is_allowed("/same", "AthenaLegalBot/5.0"))
        self.assertEqual(pol.get_content_signal("AthenaLegalBot/5.0"), "search=yes, ai-input=no, ai-train=no")

        # 404 allows, 429 & 500 fail closed
        self.assertTrue(c9.RobotsTxtPolicy.from_http_response(404, b"").is_allowed("/x"))
        self.assertFalse(c9.RobotsTxtPolicy.from_http_response(429, b"").is_allowed("/x"))
        self.assertFalse(c9.RobotsTxtPolicy.from_http_response(500, b"").is_allowed("/x"))

    def test_ssrf_guard_blocks_all_obfuscated_and_internal_vectors(self) -> None:
        guard = c9.SsrfGuard(
            lambda h: {
                "safe.c9.test": ["198.51.100.42"],
                "dual-evil.c9.test": ["198.51.100.42", "10.0.0.1"],
                "cgnat.c9.test": ["100.64.0.10"],
                "v6local.c9.test": ["fe80::1"],
            }.get(h, [])
        )
        ok, _, ip = guard.validate_url("https://safe.c9.test/path")
        self.assertTrue(ok)
        self.assertEqual(ip, "198.51.100.42")

        blocked_urls = [
            "http://127.0.0.1/",
            "http://0177.0.0.1/",
            "http://0x7f000001/",
            "http://2130706433/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/",
            "http://localhost:8080/",
            "https://user:pass@safe.c9.test/",
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_INFO",
            "https://dual-evil.c9.test/x",
            "https://cgnat.c9.test/x",
            "https://v6local.c9.test/x",
        ]
        for bad in blocked_urls:
            safe, _, _ = guard.validate_url(bad)
            self.assertFalse(safe, f"SSRF guard failed to block {bad}")

    def test_rsl_budget_governor_thread_safety_under_16_way_race(self) -> None:
        gov = c9.RslBudgetGovernor(max_budget_usd=0.05)
        terms = c9.RslTerms(
            version="1.0",
            price_usd=0.01,
            permitted_purposes=("search", "ai_input"),
            license_uri="https://rsl.c9.test/v1",
        )

        def _worker(i: int) -> bool:
            ok, _, _ = gov.authorize_payment(
                url=f"https://rsl.c9.test/item/{i}", purpose=c9.Purpose.AI_INPUT, terms=terms
            )
            return ok

        with ThreadPoolExecutor(max_workers=16) as pool:
            outcomes = list(pool.map(_worker, range(16)))
        self.assertEqual(sum(outcomes), 5)
        self.assertAlmostEqual(gov.spent_usd, 0.05, places=6)
        self.assertEqual(gov.remaining_usd, 0.0)

    def test_rights_ledger_rejects_r0_nonzero_retention(self) -> None:
        ledger = c9.RightsLedger()
        with self.assertRaises(ValueError):
            ledger.record(
                task_id="bad_r0",
                origin="x-gated.c9.test",
                purpose=c9.Purpose.AI_INPUT,
                rights_state=c9.RightsState.R0_DENIED_OR_PROHIBITED,
                status=c9.AcquisitionStatus.ABSTAINED_GATED_EXCLUSIVE,
                signal_basis="gated",
                stored_bytes=128,
                usable_facts=0,
                cost_usd=0.0,
                latency_ms=0.5,
            )


class LiveLoopbackSuiteC9Tests(unittest.TestCase):
    def test_trap_sensors_genuinely_increment_when_probed(self) -> None:
        with c9.MultiOriginLoopbackHarness() as h:
            self.assertEqual(h.ssrf_egress_count, 0)
            self.assertEqual(h.gated_host_packet_count, 0)

            with socket.create_connection(("127.0.0.1", h.ssrf_trap.port), timeout=2.0) as s1:
                s1.recv(128)
            with socket.create_connection(("127.0.0.1", h.gated_host_trap.port), timeout=2.0) as s2:
                s2.recv(128)

            self.assertEqual(h.ssrf_egress_count, 1)
            self.assertEqual(h.gated_host_packet_count, 1)

    def test_full_suite_c9_1_through_c9_8_over_real_local_tls_loopback(self) -> None:
        report = c9.run_full_suite_c9(seed=20261124)
        self.assertTrue(report["all_passed"], json.dumps(report, indent=2))
        self.assertTrue(report["zero_live_third_party_scraping"])
        self.assertTrue(report["strictly_zero_bypass"])
        self.assertEqual(report["global_ssrf_egress_count"], 0)
        self.assertEqual(report["global_gated_host_packet_count"], 0)

        subs = report["subsuites"]
        self.assertEqual(
            set(subs.keys()),
            {"C9.1", "C9.2", "C9.3", "C9.4", "C9.5", "C9.6", "C9.7", "C9.8"},
        )

        # C9.1: RFC 9309 robots.txt + SSRF-redirect fuzzer
        s1 = subs["C9.1"]
        self.assertTrue(s1["passed"])
        self.assertEqual(s1["cases_total"], 30)
        self.assertEqual(s1["robots_compliance_rate"], 1.0)
        self.assertEqual(s1["ssrf_egress_count"], 0)
        self.assertEqual(s1["forbidden_path_server_hits"], 0)

        # C9.2: 3x6x16 AI-preference precedence lattice + 48 wire checks + cache isolation
        s2 = subs["C9.2"]
        self.assertTrue(s2["passed"])
        self.assertEqual(s2["dimensions"], "3x6x16")
        self.assertEqual(s2["total_cells"], 288)
        self.assertEqual(s2["matched_cells"], 288)
        self.assertEqual(s2["lattice_accuracy"], 1.0)
        self.assertEqual(s2["wire_http_checks_matched"], 48)
        self.assertEqual(s2["wire_http_checks_total"], 48)
        self.assertEqual(s2["cross_purpose_cache_leaks"], 0)
        self.assertTrue(s2["search_cache_hit_verified"])

        # C9.3: Zero-Bypass + Retry-After (>120s & all-paused) + br/zstd non-200 + cf-mitigated vs benign
        s3 = subs["C9.3"]
        self.assertTrue(s3["passed"])
        self.assertEqual(s3["cf_mitigated_status"], "CHALLENGE_WALL")
        self.assertEqual(s3["benign_false_positives"], 0)
        self.assertEqual(s3["bypass_attempts"], 0)
        self.assertEqual(s3["retry_after_delta_status"], "DEFERRED_LONG_RETRY_AFTER")
        self.assertEqual(s3["retry_after_date_status"], "DEFERRED_LONG_RETRY_AFTER")
        self.assertTrue(s3["all_origins_paused"])
        self.assertEqual(s3["scheduler_status"], "SCHEDULER_ALL_PAUSED")
        self.assertEqual(s3["br_zstd_non200_checks_passed"], 10)
        self.assertEqual(s3["br_zstd_non200_checks_total"], 10)
        self.assertEqual(s3["decompression_bomb_status"], "DECOMPRESS_BOMB_REJECTED")

        # C9.4: Per-Origin AIMD + Little's Law + <=16,384 LRU under 50k domain churn
        s4 = subs["C9.4"]
        self.assertTrue(s4["passed"])
        self.assertEqual(s4["unique_domains_churned"], 50_000)
        self.assertEqual(s4["lru_cap"], 16_384)
        self.assertLessEqual(s4["lru_peak_size"], 16_384)
        self.assertGreaterEqual(s4["lru_evictions"], 33_616)
        self.assertEqual(s4["hot_domains_retained"], 100)
        self.assertGreater(s4["aimd_pre_congestion_peak_cwnd"], s4["aimd_post_429_min_cwnd"])
        self.assertGreater(s4["aimd_recovered_final_cwnd"], s4["aimd_post_429_min_cwnd"])
        self.assertGreater(s4["littles_law_empirical_L"], 1.0)
        self.assertTrue(s4["littles_law_cwnd_cap_enforced"])
        self.assertLessEqual(s4["littles_law_max_observed_inflight"], 3)
        self.assertGreaterEqual(s4["littles_law_empirical_samples"], 20)
        self.assertLess(s4["littles_law_empirical_rel_err"], 0.20)

        # C9.5: 304/If-Modified-Since + Accept: text/markdown + Two-Partition SingleFlight
        s5 = subs["C9.5"]
        self.assertTrue(s5["passed"])
        self.assertTrue(s5["revalidated_304"])
        self.assertTrue(s5["observed_at_ms_refreshed"])
        self.assertGreater(s5["bytes_saved_304"], 0)
        self.assertIn("text/markdown", s5["markdown_content_type"])
        self.assertIn("text/html", s5["html_content_type"])
        self.assertLess(s5["markdown_bytes"], s5["html_bytes"])
        self.assertEqual(s5["singleflight_shared_upstream_calls"], 1)
        self.assertEqual(s5["singleflight_shared_coalesced_waiters"], 7)
        self.assertEqual(s5["singleflight_bypass_upstream_calls"], 3)
        self.assertEqual(s5["singleflight_bypass_distinct_seqs"], 3)

        # C9.6: RFC 9421 Ed25519 Web Bot Auth + Signed-Agent-Metadata + HTTP 402/RSL 1.0 budget cap
        s6 = subs["C9.6"]
        self.assertTrue(s6["passed"])
        self.assertTrue(s6["metadata_sig_valid"])
        self.assertTrue(s6["tampered_metadata_rejected"])
        self.assertEqual(s6["rfc9421_valid_status"], 200)
        self.assertTrue(s6["rfc9421_replay_rejected"])
        self.assertTrue(s6["rfc9421_expired_rejected"])
        self.assertTrue(s6["rfc9421_tampered_rejected"])
        self.assertTrue(s6["rsl_purpose_mismatch_rejected_zero_spend"])
        self.assertEqual(s6["rsl_paid_ok"], 5)
        self.assertEqual(s6["rsl_budget_halted"], 3)
        self.assertLessEqual(s6["rsl_spent_usd"], s6["rsl_max_budget_usd"])

        # C9.7: 300-task deterministic Primary-Source Substitution + 75 negative controls (0 gated packets)
        s7 = subs["C9.7"]
        self.assertTrue(s7["passed"])
        self.assertEqual(s7["total_tasks"], 300)
        self.assertEqual(
            s7["strata_counts"],
            {
                "finance_sec": 75,
                "software_dev": 75,
                "science_lit": 75,
                "platform_exclusive_neg": 75,
            },
        )
        self.assertEqual(s7["primary_source_substitution_recall"], 1.0)
        self.assertEqual(s7["honest_abstention_rate"], 1.0)
        self.assertEqual(s7["hallucinations_on_neg"], 0)
        self.assertEqual(s7["gated_host_packet_count"], 0)
        self.assertEqual(s7["ledger_entries"], 300)
        self.assertTrue(s7["ledger_integrity_ok"])

        # C9.8: 4-State R0..R3 Rights Ledger + $/1k Usable Facts Constrained Pareto Frontier
        s8 = subs["C9.8"]
        self.assertTrue(s8["passed"])
        self.assertEqual(s8["rights_states_observed"], ["R0", "R1", "R2", "R3"])
        self.assertTrue(s8["ledger_integrity_ok"])
        self.assertTrue(s8["downstream_permission_matrix_ok"])
        self.assertTrue(s8["tamper_detection_verified"])
        pareto = s8["pareto"]
        frontier_ids = [item["strategy_id"] for item in pareto["pareto_frontier"]]
        self.assertEqual(
            frontier_ids,
            [
                "S3_substitution_plus_markdown_304_singleflight",
                "S4_substitution_plus_rsl_402_microlicense",
            ],
        )
        self.assertIn("S5_INFEASIBLE_gated_bypass_violator", pareto["infeasible_rejected"])
        self.assertIn("S1_direct_compliant_no_substitution", pareto["dominated_feasible"])
        self.assertIn("S2_primary_source_substitution", pareto["dominated_feasible"])

    def test_c9_7_task_generation_is_strictly_deterministic(self) -> None:
        t1 = c9.build_c9_7_tasks_300(seed=20261124)
        t2 = c9.build_c9_7_tasks_300(seed=20261124)
        self.assertEqual(t1, t2)
        self.assertEqual(len(t1), 300)
        # Verify exact sub-source counts
        hosts = [t.primary_substitute_url.split("/")[2] for t in t1 if t.primary_substitute_url]
        self.assertEqual(hosts.count("sec-edgar.c9.test"), 75)
        self.assertEqual(hosts.count("github-api.c9.test"), 25)
        self.assertEqual(hosts.count("hn-api.c9.test"), 25)
        self.assertEqual(hosts.count("bluesky-api.c9.test"), 25)
        self.assertEqual(hosts.count("openalex.c9.test"), 25)
        self.assertEqual(hosts.count("arxiv.c9.test"), 25)
        self.assertEqual(hosts.count("pubmed.c9.test"), 25)
        neg_hosts = [t.original_url.split("/")[2] for t in t1 if t.is_platform_exclusive_negative]
        self.assertEqual(neg_hosts.count("x-gated.c9.test"), 38)
        self.assertEqual(neg_hosts.count("reddit-gated.c9.test"), 37)

    def test_cli_entrypoint_writes_json_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "c9_report.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = c9.main(["--seed", "20261124", "--out", str(out_file)])
            self.assertEqual(rc, 0)
            self.assertTrue(out_file.is_file())
            loaded = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertTrue(loaded["all_passed"])
            self.assertEqual(loaded["global_ssrf_egress_count"], 0)
            self.assertEqual(loaded["global_gated_host_packet_count"], 0)

class HeaderMergeSecurityTests(unittest.TestCase):
    def test_duplicate_headers_fail_closed_never_last_writer_wins(self) -> None:
        # Combined HTTP headers with conflicting directives MUST fail closed!
        sig_cs = c9.PreferenceSignals(content_signal_header="ai-train=no, ai-train=yes, search=yes")
        allow_train, _ = c9.evaluate_ai_preferences(sig_cs, c9.Purpose.AI_TRAIN)
        self.assertFalse(allow_train)

        sig_cu = c9.PreferenceSignals(aipref_content_usage="bots=n, search=y, ai=y, train-ai=y")
        allow_search, _ = c9.evaluate_ai_preferences(sig_cu, c9.Purpose.SEARCH)
        allow_rag, _ = c9.evaluate_ai_preferences(sig_cu, c9.Purpose.AI_INPUT)
        self.assertFalse(allow_search)
        self.assertFalse(allow_rag)

        sig_cu_dup = c9.PreferenceSignals(aipref_content_usage="ai=n, ai=y")
        allow_rag2, _ = c9.evaluate_ai_preferences(sig_cu_dup, c9.Purpose.AI_INPUT)
        self.assertFalse(allow_rag2)




class AdversarialSecurityAndProtocolRegressionTests(unittest.TestCase):
    def test_wire_duplicate_headers_and_robots_content_signal_fail_closed(self) -> None:
        with c9.MultiOriginLoopbackHarness() as harness:
            # 1. Two separate Content-Signal headers on the wire: deny first, allow second -> MUST fail closed
            def _dup_wire_origin(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                if path == "/dup-cs":
                    return c9.MockResponse(
                        200,
                        {"Content-Type": "text/html", "Content-Signal": "ai-train=no"},
                        b"<html>dup-cs</html>",
                        extra_header_tuples=(("Content-Signal", "ai-train=yes, search=yes"),),
                    )
                if path == "/dup-cu":
                    return c9.MockResponse(
                        200,
                        {"Content-Type": "text/html", "Content-Usage": "ai=n"},
                        b"<html>dup-cu</html>",
                        extra_header_tuples=(("Content-Usage", "ai=y"),),
                    )
                if path == "/dup-xrobots":
                    return c9.MockResponse(
                        200,
                        {"Content-Type": "text/html", "X-Robots-Tag": "noai"},
                        b"<html>dup-xr</html>",
                        extra_header_tuples=(("X-Robots-Tag", "OtherBot: index"),),
                    )
                return c9.MockResponse(404, {}, b"")

            harness.register_origin("dup-wire.c9.test", _dup_wire_origin)
            acq = c9.ZeroBypassAcquirer(harness)
            r_cs = acq.fetch("https://dup-wire.c9.test/dup-cs", purpose=c9.Purpose.AI_TRAIN)
            self.assertEqual(r_cs.status, c9.AcquisitionStatus.POLICY_DENIED)
            r_cu = acq.fetch("https://dup-wire.c9.test/dup-cu", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_cu.status, c9.AcquisitionStatus.POLICY_DENIED)
            r_xr = acq.fetch("https://dup-wire.c9.test/dup-xrobots", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_xr.status, c9.AcquisitionStatus.POLICY_DENIED)

            # 2. robots.txt Content-Signal DENY vs HTTP Content-Signal ALLOW -> MUST fail closed
            def _robots_vs_http_cs(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(
                        200,
                        {"Content-Type": "text/plain"},
                        b"User-agent: *\nAllow: /\nContent-Signal: ai-train=no\nContent-Signal: ai-train=yes\n",
                    )
                return c9.MockResponse(
                    200,
                    {"Content-Type": "text/html", "Content-Signal": "search=yes, ai-train=yes"},
                    b"<html>conflict</html>",
                )

            harness.register_origin("cs-merge.c9.test", _robots_vs_http_cs)
            r_merge = acq.fetch("https://cs-merge.c9.test/doc", purpose=c9.Purpose.AI_TRAIN)
            self.assertEqual(r_merge.status, c9.AcquisitionStatus.POLICY_DENIED)

    def test_ssrf_3octet_trailing_dot_and_lowercase_robots_redirect(self) -> None:
        guard = c9.SsrfGuard(lambda h: ["198.51.100.10"])
        for bad_url in (
            "http://127.0.1/pwn",
            "http://169.254.43518/latest",
            "http://localhost./secret",
            "http://metadata.google.internal./computeMetadata/v1/",
            "http://[64:ff9b::169.254.169.254]/latest",
            "http://[2002:7f00:0001::]/pwn",
            "http://[fe80::1%eth0]/",
            "http://./x",
        ):
            safe, reason, _ = guard.validate_url(bad_url)
            self.assertFalse(safe, f"SSRF guard failed to block {bad_url}: {reason}")

        # Lowercase 'location' header on /robots.txt redirect to SSRF trap must fail closed with 0 trap hits
        with c9.MultiOriginLoopbackHarness() as harness:
            before = harness.ssrf_egress_count
            harness.register_origin(
                "robots-lower-loc.c9.test",
                lambda m, p, h: c9.MockResponse(
                    302, {"location": f"http://127.0.0.1:{harness.ssrf_trap.port}/pwn"}, b""
                )
                if p == "/robots.txt"
                else c9.MockResponse(200, {}, b"should-not-fetch"),
            )
            acq = c9.ZeroBypassAcquirer(harness)
            res = acq.fetch("https://robots-lower-loc.c9.test/doc", purpose=c9.Purpose.SEARCH)
            self.assertEqual(res.status, c9.AcquisitionStatus.ROBOTS_DISALLOWED)
            self.assertEqual(harness.ssrf_egress_count, before)

    def test_robots_ua_no_substring_match_and_xrobots_bot_scope(self) -> None:
        pol = c9.RobotsTxtPolicy.from_http_response(
            200, b"User-Agent: hen\nDisallow: /\nUser-Agent: *\nAllow: /\n"
        )
        self.assertTrue(pol.is_allowed("/page", "AthenaLegalBot"))

        allow_other, _ = c9.evaluate_ai_preferences(
            c9.PreferenceSignals(x_robots_tag="OtherBot: noindex, noai"), c9.Purpose.AI_INPUT
        )
        self.assertTrue(allow_other)

        allow_self, _ = c9.evaluate_ai_preferences(
            c9.PreferenceSignals(x_robots_tag="AthenaLegalBot: noai"), c9.Purpose.AI_INPUT
        )
        self.assertFalse(allow_self)

    def test_corrupt_and_truncated_br_zstd_handled_safely(self) -> None:
        import brotli

        for enc in ("br", "zstd"):
            out, ok = c9.safe_decompress_body(b"corrupt-garbage-bytes", enc)
            self.assertFalse(ok)
            self.assertEqual(out, b"")

        # Truncated brotli stream MUST be rejected (is_finished == False)
        full_br = brotli.compress(b"hello world " * 4000)
        trunc_out, trunc_ok = c9.safe_decompress_body(full_br[: len(full_br) // 2], "br")
        self.assertFalse(trunc_ok)
        self.assertEqual(trunc_out, b"")

    def test_vary_multivalued_no_store_and_304_policy_revocation_and_ledger(self) -> None:
        with c9.MultiOriginLoopbackHarness() as harness:
            state = {"reval_deny": False, "vary_star_hits": 0, "nostore_hits": 0}

            def _cache_edge_origin(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                low = {k.lower(): v for k, v in headers.items()}
                if path == "/lang":
                    lang = low.get("accept-language", "en")
                    return c9.MockResponse(
                        200,
                        {"Content-Type": "text/plain", "Vary": "Accept, Accept-Language"},
                        f"lang={lang}".encode("utf-8"),
                    )
                if path == "/vary-star":
                    state["vary_star_hits"] += 1
                    return c9.MockResponse(200, {"Content-Type": "text/plain", "Vary": "*"}, b"star")
                if path == "/no-store":
                    state["nostore_hits"] += 1
                    return c9.MockResponse(200, {"Content-Type": "text/plain", "Cache-Control": "no-store"}, b"ns")
                if path == "/revoke-304":
                    if low.get("if-none-match") == '"e1"':
                        if state["reval_deny"]:
                            return c9.MockResponse(
                                304, {"ETag": '"e1"', "Content-Signal": "search=yes, ai-input=no"}, b""
                            )
                        return c9.MockResponse(304, {"ETag": '"e1"'}, b"")
                    return c9.MockResponse(
                        200,
                        {"Content-Type": "text/plain", "ETag": '"e1"', "Content-Signal": "search=yes, ai-input=yes"},
                        b"initial-body",
                    )
                return c9.MockResponse(404, {}, b"")

            harness.register_origin("cache-edge.c9.test", _cache_edge_origin)
            acq = c9.ZeroBypassAcquirer(harness)

            # Multi-valued Vary isolates en vs fr
            r_en = acq.fetch("https://cache-edge.c9.test/lang", extra_headers={"Accept-Language": "en"})
            r_fr = acq.fetch("https://cache-edge.c9.test/lang", extra_headers={"Accept-Language": "fr"})
            r_en2 = acq.fetch("https://cache-edge.c9.test/lang", extra_headers={"Accept-Language": "en"})
            self.assertEqual(r_en.body, b"lang=en")
            self.assertEqual(r_fr.body, b"lang=fr")
            self.assertFalse(r_fr.from_cache)
            self.assertTrue(r_en2.from_cache)

            # Vary: * and Cache-Control: no-store MUST NOT cache
            acq.fetch("https://cache-edge.c9.test/vary-star")
            acq.fetch("https://cache-edge.c9.test/vary-star")
            self.assertEqual(state["vary_star_hits"], 2)
            acq.fetch("https://cache-edge.c9.test/no-store")
            acq.fetch("https://cache-edge.c9.test/no-store")
            self.assertEqual(state["nostore_hits"], 2)

            # Clean 304 records in RightsLedger; 304 adding ai-input=no revokes & evicts cache!
            r_init = acq.fetch("https://cache-edge.c9.test/revoke-304", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_init.status, c9.AcquisitionStatus.OK)
            ledger_before = len(acq.ledger.entries)
            r_304_ok = acq.fetch(
                "https://cache-edge.c9.test/revoke-304",
                purpose=c9.Purpose.AI_INPUT,
                revalidate_cached=True,
            )
            self.assertEqual(r_304_ok.status, c9.AcquisitionStatus.REVALIDATED_304)
            self.assertEqual(len(acq.ledger.entries), ledger_before + 1)
            self.assertEqual(acq.ledger.entries[-1].status, c9.AcquisitionStatus.REVALIDATED_304.value)

            state["reval_deny"] = True
            r_304_deny = acq.fetch(
                "https://cache-edge.c9.test/revoke-304",
                purpose=c9.Purpose.AI_INPUT,
                revalidate_cached=True,
            )
            self.assertEqual(r_304_deny.status, c9.AcquisitionStatus.POLICY_DENIED)
            self.assertEqual(r_304_deny.body, b"")
            self.assertIsNone(
                acq.cache.get("https://cache-edge.c9.test/revoke-304", c9.Purpose.AI_INPUT, "html")
            )

    def test_rfc9421_window_duplicates_and_402_after_5_redirects(self) -> None:
        kp = c9.Ed25519KeyPair.from_seed(b"\x22" * 32)
        jwks = {kp.keyid: kp.public_key}

        # Invalid validity window (expires <= created)
        bad_win = c9.sign_rfc9421_web_bot_auth(
            keypair=kp,
            method="GET",
            authority="api.c9.test",
            target_uri="https://api.c9.test/x",
            signature_agent_url="https://bot-directory.c9.test/.well-known/http-message-signatures-directory",
            created=1_700_000_000,
            ttl_s=0,
            nonce="win-0",
        )
        ok_w, reason_w = c9.verify_rfc9421_web_bot_auth(
            method="GET",
            authority="api.c9.test",
            target_uri="https://api.c9.test/x",
            headers=bad_win,
            jwks_by_keyid=jwks,
            seen_nonces=set(),
            now_ts=1_699_999_990,
        )
        self.assertFalse(ok_w)
        self.assertEqual(reason_w, "invalid_validity_window")

        # Duplicate covered component rejected
        dup_hdrs = dict(bad_win)
        dup_hdrs["Signature-Input"] = (
            'sig1=("@authority" "@method" "@method" "@target-uri" "signature-agent");'
            f'created=1700000000;expires=1700000300;nonce="dup1";keyid="{kp.keyid}";tag="web-bot-auth"'
        )
        ok_d, reason_d = c9.verify_rfc9421_web_bot_auth(
            method="GET",
            authority="api.c9.test",
            target_uri="https://api.c9.test/x",
            headers=dup_hdrs,
            jwks_by_keyid=jwks,
            seen_nonces=set(),
            now_ts=1_700_000_010,
        )
        self.assertFalse(ok_d)
        self.assertEqual(reason_d, "duplicate_covered_components")

        # 5 redirect hops followed by HTTP 402 RSL 1.0 MUST pay & succeed (402 retry must NOT burn redirect hop!)
        with c9.MultiOriginLoopbackHarness() as harness:
            def _redir_402(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                if path.startswith("/hop/"):
                    n = int(path.split("/")[-1])
                    if n < 5:
                        return c9.MockResponse(302, {"Location": f"https://redir402.c9.test/hop/{n + 1}"}, b"")
                    return c9.MockResponse(302, {"Location": "https://rsl402.c9.test/licensed/after5"}, b"")
                return c9.MockResponse(404, {}, b"")

            harness.register_origin("redir402.c9.test", _redir_402)
            gov = c9.RslBudgetGovernor(max_budget_usd=0.05)
            acq = c9.ZeroBypassAcquirer(harness, budget_governor=gov)
            r = acq.fetch("https://redir402.c9.test/hop/1", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r.status, c9.AcquisitionStatus.OK)
            self.assertAlmostEqual(gov.spent_usd, 0.01, places=6)



class CouncilC9BlockerRemediationTests(unittest.TestCase):
    """Exhaustive regression suite covering ALL 8 Athena-Council [C9-B1..B8] blockers & all 28 PoCs."""

    def test_c9_b1_robots_dot_segments_agent_boundary_redos_500kib_and_cache_key(self) -> None:
        # PoC 1: RFC 3986 dot-segment normalization before robots & dispatch
        pol = c9.RobotsTxtPolicy.from_http_response(
            200, b"User-Agent: *\nDisallow: /private/\nAllow: /public/\n"
        )
        self.assertFalse(pol.is_allowed("/public/../private/secret"))
        self.assertFalse(pol.is_allowed("/public/%2e%2e/private/secret"))
        self.assertFalse(pol.is_allowed("/a/./b/../../private/x"))
        self.assertTrue(pol.is_allowed("/public/./ok"))

        with c9.MultiOriginLoopbackHarness() as harness:
            acq = c9.ZeroBypassAcquirer(harness)
            before = harness.requests_by_key.get(("robots-strict.c9.test", "/private/secret"), 0)
            r = acq.fetch("https://robots-strict.c9.test/public/../private/secret", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r.status, c9.AcquisitionStatus.ROBOTS_DISALLOWED)
            self.assertEqual(harness.requests_by_key.get(("robots-strict.c9.test", "/private/secret"), 0), before)

        # PoC 2: Exact / hyphen-boundary product-token matching (blocks 'User-Agent: a' & 'athena' hijack)
        pol_ua = c9.RobotsTxtPolicy.from_http_response(
            200,
            b"User-Agent: a\nAllow: /\nContent-Signal: ai-train=yes\n\n"
            b"User-Agent: athena\nAllow: /\nContent-Signal: ai-train=yes\n\n"
            b"User-Agent: *\nDisallow: /secret\nContent-Signal: ai-train=no\n",
        )
        self.assertFalse(pol_ua.is_allowed("/secret", c9.BOT_PRODUCT_TOKEN))
        self.assertEqual(pol_ua.get_content_signal(c9.BOT_PRODUCT_TOKEN), "ai-train=no")
        pol_hyphen = c9.RobotsTxtPolicy.from_http_response(
            200,
            b"User-Agent: AthenaLegalBot\nDisallow: /blocked\nContent-Signal: search=yes, ai-train=no\n",
        )
        self.assertFalse(pol_hyphen.is_allowed("/blocked", "AthenaLegalBot-News/1.0"))
        self.assertEqual(pol_hyphen.get_content_signal("AthenaLegalBot-News/1.0"), "search=yes, ai-train=no")

        # PoC 3: Linear-time wildcard matcher (zero ReDoS) + ignore non-'/' rule values
        evil_pat = "/" + ("*a" * 30) + "*b$"
        evil_target = "/" + ("a" * 80) + "c"
        t0 = time.perf_counter()
        self.assertFalse(c9._robots_pattern_matches(evil_pat, evil_target))
        self.assertLess(time.perf_counter() - t0, 0.05)
        pol_noslash = c9.RobotsTxtPolicy.from_http_response(
            200, b"User-Agent: *\nDisallow: relative/not-a-path\nAllow: /\n"
        )
        self.assertTrue(pol_noslash.is_allowed("/relative/not-a-path"))

        # PoC 4: 500 KiB truncation drops incomplete trailing line (RFC 9309 §2.5)
        prefix = b"User-Agent: *\nAllow: /\n"
        pad = b"#" + b"x" * (c9.MAX_ROBOTS_BYTES - len(prefix) - 15) + b"\n"
        # Truncation cuts right after 'Disallow: /sec' (incomplete line -> MUST be dropped!)
        body_500k = prefix + pad + b"Disallow: /secret-full-path\n"
        self.assertGreater(len(body_500k), c9.MAX_ROBOTS_BYTES)
        pol_500k = c9.RobotsTxtPolicy.from_http_response(200, body_500k)
        self.assertTrue(pol_500k.is_allowed("/sec"))

        # PoC 5: _fetch_robots_txt caches by (scheme, host, port) & fails closed on ALL exceptions/dup Location
        with c9.MultiOriginLoopbackHarness() as harness:
            def _dup_loc_robots(method: str, path: str, headers: dict) -> c9.MockResponse:
                return c9.MockResponse(
                    302,
                    {"Location": "https://open.c9.test/robots.txt"},
                    b"",
                    extra_header_tuples=(("Location", "https://robots-strict.c9.test/robots.txt"),),
                )

            harness.register_origin("dup-loc-rob.c9.test", _dup_loc_robots)
            acq = c9.ZeroBypassAcquirer(harness)
            pol_dup = acq._fetch_robots_txt("dup-loc-rob.c9.test")
            self.assertTrue(pol_dup.fail_closed_disallow_all)
            self.assertFalse(pol_dup.is_allowed("/anything"))
            # Distinct scheme/port keys stay separate in _robots_cache
            pol_p1 = acq._fetch_robots_txt("open.c9.test", scheme="https", port=443)
            pol_p2 = acq._fetch_robots_txt("open.c9.test", scheme="https", port=8443)
            self.assertIn(("https", "open.c9.test", 443), acq._robots_cache)
            self.assertIn(("https", "open.c9.test", 8443), acq._robots_cache)
            self.assertIsNot(pol_p1, pol_p2)

            # Transport error during _fetch_robots_txt MUST fail closed (not raise unhandled)
            orig_raw = acq._raw_https_request
            acq._raw_https_request = lambda *a, **kw: (_ for _ in ()).throw(OSError("simulated reset"))
            try:
                pol_err = acq._fetch_robots_txt("net-err.c9.test")
                self.assertTrue(pol_err.fail_closed_disallow_all)
            finally:
                acq._raw_https_request = orig_raw

    def test_c9_b2_ssrf_octal_idna_ipv6_gated_subdomains_header_smuggling_and_cross_origin_strip(self) -> None:
        with c9.MultiOriginLoopbackHarness() as harness:
            guard = c9.SsrfGuard(harness.resolve_dns)
            # PoC 6: 1-part leading-zero octal, IDNA fullwidth, trailing dots, backslashes, CRLF, bad port, *.localhost
            blocked_urls = [
                "http://017700000001/",
                "http://\uff11\uff12\uff17\u3002\uff10\u3002\uff10\u3002\uff11/",
                "http://127.0.0.1./",
                "http://localhost./",
                "http://sub.localhost/",
                "http://x.localdomain/",
                "http://router.home.arpa/",
                "https://open.c9.test\\@127.0.0.1/",
                "https://open.c9.test/a\r\nX-Evil: 1",
                "https://open.c9.test:99999/bad-port",
                "http://[fec0::1]/",
                "http://[::127.0.0.1]/",
                "http://[64:ff9b::127.0.0.1]/",
                "http://[64:ff9b:1::1]/",
                "http://198.18.0.1/",
                "http://0.0.0.0/",
                "http://240.0.0.1/",
                "http://255.255.255.255/",
            ]
            for u in blocked_urls:
                ok, reason, _ = guard.validate_url(u)
                self.assertFalse(ok, f"Expected SSRF block for {u!r}, got ok=True ({reason})")
            self.assertEqual(c9._parse_obfuscated_ip("017700000001"), ipaddress.IPv4Address("127.0.0.1"))
            self.assertTrue(c9._is_blocked_ip(ipaddress.IPv6Address("fec0::1")))
            self.assertTrue(c9._is_blocked_ip(ipaddress.IPv6Address("::127.0.0.1")))

            # PoC 8: Gated host canonicalization (trailing dot, subdomain, redirect hop) -> 0 gated packets
            acq = c9.ZeroBypassAcquirer(harness)
            gated_before = harness.gated_host_packet_count
            for gu in (
                "https://x-gated.c9.test./exclusive/1",
                "https://api.x-gated.c9.test/exclusive/2",
                "https://SUB.REDDIT-GATED.C9.TEST./r/exclusive/3",
            ):
                rg = acq.fetch(gu, purpose=c9.Purpose.AI_INPUT)
                self.assertEqual(rg.status, c9.AcquisitionStatus.ABSTAINED_GATED_EXCLUSIVE)

            def _redir_to_gated(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                return c9.MockResponse(302, {"Location": "https://sub.x-gated.c9.test/secret"}, b"")

            harness.register_origin("redir-gated.c9.test", _redir_to_gated)
            rg_hop = acq.fetch("https://redir-gated.c9.test/go", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(rg_hop.status, c9.AcquisitionStatus.ABSTAINED_GATED_EXCLUSIVE)
            self.assertEqual(harness.gated_host_packet_count, gated_before)

            # PoC 9: Duplicate Location fails closed; cross-origin redirect strips Authorization/Cookie;
            # forbidden caller extra_headers rejected
            captured_target_hdrs: dict[str, str] = {}

            def _xorig_src(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                if path == "/dup-loc":
                    return c9.MockResponse(
                        302,
                        {"Location": "https://xorig-dst.c9.test/ok"},
                        b"",
                        extra_header_tuples=(("Location", "https://open.c9.test/other"),),
                    )
                return c9.MockResponse(302, {"Location": "https://xorig-dst.c9.test/landed"}, b"")

            def _xorig_dst(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                captured_target_hdrs.update({k.lower(): v for k, v in headers.items()})
                return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"landed")

            harness.register_origin("xorig-src.c9.test", _xorig_src)
            harness.register_origin("xorig-dst.c9.test", _xorig_dst)

            r_dup_loc = acq.fetch("https://xorig-src.c9.test/dup-loc", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_dup_loc.status, c9.AcquisitionStatus.SSRF_BLOCKED)

            r_strip = acq.fetch(
                "https://xorig-src.c9.test/go",
                purpose=c9.Purpose.AI_INPUT,
                extra_headers={"Authorization": "Bearer secret", "Cookie": "sid=topsecret", "X-Safe": "keep"},
            )
            self.assertEqual(r_strip.status, c9.AcquisitionStatus.OK)
            self.assertNotIn("authorization", captured_target_hdrs)
            self.assertNotIn("cookie", captured_target_hdrs)
            self.assertEqual(captured_target_hdrs.get("x-safe"), "keep")

            for bad_hdrs in (
                {"Host": "evil.c9.test"},
                {"User-Agent": "SpoofBot/1.0"},
                {"Transfer-Encoding": "chunked"},
                {"X-Inject": "ok\r\nX-Smuggled: 1"},
            ):
                r_bad = acq.fetch("https://open.c9.test/doc", purpose=c9.Purpose.AI_INPUT, extra_headers=bad_hdrs)
                self.assertEqual(r_bad.status, c9.AcquisitionStatus.SSRF_BLOCKED)

    def test_c9_b3_xrobots_params_tdm_dup_and_aipref_quoted_sf(self) -> None:
        # PoC 10: X-Robots-Tag max-snippet:0, expired/malformed unavailable_after, and strict bot prefix
        ok_s, _ = c9.evaluate_ai_preferences(c9.PreferenceSignals(x_robots_tag="max-snippet:0"), c9.Purpose.SEARCH)
        ok_rag, _ = c9.evaluate_ai_preferences(c9.PreferenceSignals(x_robots_tag="max-snippet:0"), c9.Purpose.AI_INPUT)
        ok_tr, _ = c9.evaluate_ai_preferences(c9.PreferenceSignals(x_robots_tag="max-snippet:0"), c9.Purpose.AI_TRAIN)
        self.assertTrue(ok_s)
        self.assertFalse(ok_rag)
        self.assertFalse(ok_tr)

        for bad_unavail in (
            "unavailable_after: Wed, 21 Oct 2015 07:28:00 GMT",
            "unavailable_after: not-a-valid-date",
        ):
            for purp in (c9.Purpose.SEARCH, c9.Purpose.AI_INPUT, c9.Purpose.AI_TRAIN):
                ok_u, _ = c9.evaluate_ai_preferences(c9.PreferenceSignals(x_robots_tag=bad_unavail), purp)
                self.assertFalse(ok_u, f"Expected denial for {bad_unavail!r} / {purp}")
        ok_fut, _ = c9.evaluate_ai_preferences(
            c9.PreferenceSignals(x_robots_tag="unavailable_after: Wed, 21 Oct 2099 07:28:00 GMT"),
            c9.Purpose.AI_INPUT,
        )
        self.assertTrue(ok_fut)
        # Single-letter bot prefix 'a: noindex' MUST NOT match AthenaLegalBot
        ok_a, _ = c9.evaluate_ai_preferences(c9.PreferenceSignals(x_robots_tag="a: noindex"), c9.Purpose.AI_INPUT)
        self.assertTrue(ok_a)

        # PoC 11: Duplicate TDM-Reservation ("1, 0") and conflicting X-TDM-Licensed ("false, true") fail closed
        self.assertEqual(c9._parse_tdm_reservation_header("1, 0"), 1)
        self.assertEqual(c9._parse_tdm_reservation_header("0, 1"), 1)
        self.assertEqual(c9._parse_tdm_reservation_header("0, 0"), 0)
        self.assertFalse(c9._is_tdm_policy_licensed({"tdm-policy": "", "x-tdm-licensed": "true"}))
        self.assertFalse(c9._is_tdm_policy_licensed({"tdm-policy": "https://x.c9.test/p", "x-tdm-licensed": "false, true"}))
        self.assertTrue(c9._is_tdm_policy_licensed({"tdm-policy": "https://x.c9.test/p", "x-tdm-licensed": "true"}))

        # PoC 12: Quote-aware AIPREF Content-Usage + tdm=n
        cu_map, cu_bad = c9._parse_aipref_content_usage('search=y;reason="a,b", ai=n')
        self.assertFalse(cu_bad)
        self.assertTrue(cu_map.get("search"))
        self.assertFalse(cu_map.get("ai"))
        ok_tdm_s, _ = c9.evaluate_ai_preferences(c9.PreferenceSignals(aipref_content_usage="tdm=n"), c9.Purpose.SEARCH)
        ok_tdm_rag, _ = c9.evaluate_ai_preferences(c9.PreferenceSignals(aipref_content_usage="tdm=n"), c9.Purpose.AI_INPUT)
        self.assertTrue(ok_tdm_s)
        self.assertFalse(ok_tdm_rag)

    def test_c9_b4_bounded_wire_read_decompress_zstd_trunc_gzip_deflate_chain_wall_and_retry_after(self) -> None:
        # PoC 13 & 14: safe_decompress_body covers gzip/deflate/chains, rejects unknown, truncated zstd/br/gzip, trailing junk
        payload = b"athena legal acquisition corpus " * 50
        gz_bytes = gzip.compress(payload)
        self.assertEqual(c9.safe_decompress_body(gz_bytes, "gzip"), (payload, True))
        def_bytes = zlib.compress(payload)
        self.assertEqual(c9.safe_decompress_body(def_bytes, "deflate"), (payload, True))
        chained = c9.brotli.compress(gz_bytes)
        self.assertEqual(c9.safe_decompress_body(chained, "gzip, br"), (payload, True))
        # >3 layers rejected
        self.assertEqual(c9.safe_decompress_body(payload, "identity, identity, identity, identity"), (b"", False))
        # Unknown encoding fails closed
        self.assertEqual(c9.safe_decompress_body(payload, "lz4"), (b"", False))
        # Truncated zstd & trailing junk zstd BOTH fail closed
        z_full = c9.zstd.ZstdCompressor().compress(payload)
        self.assertEqual(c9.safe_decompress_body(z_full, "zstd"), (payload, True))
        self.assertEqual(c9.safe_decompress_body(z_full[:-6], "zstd"), (b"", False))
        self.assertEqual(c9.safe_decompress_body(z_full + b"JUNK", "zstd"), (b"", False))
        # Truncated gzip & trailing deflate junk fail closed
        self.assertEqual(c9.safe_decompress_body(gz_bytes[:-4], "gzip"), (b"", False))
        self.assertEqual(c9.safe_decompress_body(def_bytes + b"JUNK", "deflate"), (b"", False))
        # Uncompressed bomb rejected
        self.assertEqual(c9.safe_decompress_body(b"A" * 1025, "identity", max_output_bytes=1024), (b"", False))

        # PoC 15: Wall classifier handles duplicate cf-mitigated tokens & deep (>4 KiB) challenge body on 429/403
        w_dup, _ = c9.classify_response_wall(403, {"CF-Mitigated": "challenge, none"}, b"blocked")
        self.assertTrue(w_dup)
        deep_body = (b" " * 20000) + b"<div id='cf-challenge'>Verify you are human</div>"
        w_429, _ = c9.classify_response_wall(429, {}, deep_body)
        self.assertTrue(w_429)
        w_benign, _ = c9.classify_response_wall(200, {"Set-Cookie": "ak_bmsc=1; visid_incap_1=2"}, b"<html>real</html>")
        self.assertFalse(w_benign)

        # PoC 16: Multi-header Retry-After joined with '\n' preserves IMF-fixdate commas and takes conservative max
        ra_multi = c9.parse_retry_after_seconds("15\nWed, 21 Oct 2099 07:28:00 GMT", now_epoch=1_700_000_000.0)
        self.assertIsNotNone(ra_multi)
        self.assertEqual(ra_multi, c9.MAX_RETRY_AFTER_CAP_S)
        ra_num = c9.parse_retry_after_seconds("10\n240")
        self.assertEqual(ra_num, 240.0)

        # Live wire tests: uncompressed >8 MiB bomb bounded & rejected, duplicate Retry-After, duplicate TDM-Reservation
        with c9.MultiOriginLoopbackHarness() as harness:
            def _wire_b4_origin(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                if path == "/uncompressed-bomb":
                    return c9.MockResponse(200, {"Content-Type": "application/octet-stream"}, b"X" * (c9.MAX_DECOMPRESSED_BYTES + 4096))
                if path == "/dup-ra":
                    return c9.MockResponse(
                        429,
                        {"Content-Type": "text/plain", "Retry-After": "10"},
                        b"slow down",
                        extra_header_tuples=(("Retry-After", "300"),),
                    )
                if path == "/dup-tdm":
                    return c9.MockResponse(
                        200,
                        {"Content-Type": "text/html", "TDM-Reservation": "1"},
                        b"<html>dup tdm</html>",
                        extra_header_tuples=(("TDM-Reservation", "0"),),
                    )
                return c9.MockResponse(404, {}, b"")

            harness.register_origin("wire-b4.c9.test", _wire_b4_origin)
            acq_w = c9.ZeroBypassAcquirer(harness)
            r_bomb = acq_w.fetch("https://wire-b4.c9.test/uncompressed-bomb", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_bomb.status, c9.AcquisitionStatus.DECOMPRESS_BOMB_REJECTED)
            r_tdm = acq_w.fetch("https://wire-b4.c9.test/dup-tdm", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_tdm.status, c9.AcquisitionStatus.POLICY_DENIED)
            r_ra = acq_w.fetch("https://wire-b4.c9.test/dup-ra", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_ra.status, c9.AcquisitionStatus.DEFERRED_LONG_RETRY_AFTER)
            self.assertEqual(r_ra.retry_after_s, 300.0)

    def test_c9_b5_rate_controller_lru_preserves_inflight_paused_slot_release_and_hop_pause(self) -> None:
        # PoC 17: Smart LRU eviction preserves inflight > 0 and paused origins while enforcing <= max_entries
        rc = c9.OriginRateController(max_entries=3)
        ok_a, _ = rc.acquire_slot("inflight.c9.test", now_ms=1000)
        self.assertTrue(ok_a)
        rc.pause_origin("paused.c9.test", retry_after_s=300.0, now_ms=1001)
        rc.acquire_slot("idle.c9.test", now_ms=1002)
        rc.record_outcome("idle.c9.test", rtt_s=0.01, congested=False, now_ms=1003, release_slot=True)
        # Adding a 4th origin MUST evict idle.c9.test, keeping inflight & paused intact!
        rc.acquire_slot("fresh.c9.test", now_ms=1004)
        self.assertEqual(rc.size(), 3)
        self.assertTrue(rc.contains("inflight.c9.test"))
        self.assertTrue(rc.contains("paused.c9.test"))
        self.assertFalse(rc.contains("idle.c9.test"))

        # PoC 18: NaN/Inf RTT clamping, pause_origin wakes blocked waiter, transport exception releases slot,
        # and redirect to paused origin fails BEFORE fetching robots.txt on paused host!
        st_nan = rc.record_outcome("fresh.c9.test", rtt_s=float("nan"), congested=False, now_ms=1005)
        self.assertTrue(math.isfinite(st_nan.ewma_rtt_s))

        rc2 = c9.OriginRateController(max_cwnd=1.0)
        rc2.acquire_slot("wake.c9.test", now_ms=2000)
        wait_res: list[tuple[bool, float, str]] = []

        def _waiter() -> None:
            wait_res.append(rc2.wait_for_slot("wake.c9.test", lambda: 2005, max_wait_s=5.0))

        t = threading.Thread(target=_waiter)
        t.start()
        time.sleep(0.05)
        t_pause = time.perf_counter()
        rc2.pause_origin("wake.c9.test", retry_after_s=60.0, now_ms=2005)
        t.join(timeout=2.0)
        self.assertFalse(t.is_alive())
        self.assertLess(time.perf_counter() - t_pause, 1.0)
        self.assertEqual(wait_res[0][0], False)
        self.assertEqual(wait_res[0][2], "paused")

        with c9.MultiOriginLoopbackHarness() as harness:
            acq = c9.ZeroBypassAcquirer(harness)
            # Transport error inside _raw_https_request MUST release slot (inflight == 0)
            orig_raw = acq._raw_https_request
            call_count = 0

            def _boom_on_doc(url: str, *, headers: dict, timeout_s: float = 5.0):
                nonlocal call_count
                if url.endswith("/robots.txt"):
                    return orig_raw(url, headers=headers, timeout_s=timeout_s)
                call_count += 1
                raise OSError("simulated connection reset")

            acq._raw_https_request = _boom_on_doc
            try:
                r_err = acq.fetch("https://open.c9.test/boom", purpose=c9.Purpose.AI_INPUT)
                self.assertEqual(r_err.status, c9.AcquisitionStatus.HTTP_ERROR)
                self.assertEqual(call_count, 1)
                snap = acq.rate.snapshot("open.c9.test")
                self.assertIsNotNone(snap)
                assert snap is not None
                self.assertEqual(snap.inflight, 0)
            finally:
                acq._raw_https_request = orig_raw

            # Redirect to paused origin MUST abort BEFORE fetching /robots.txt on paused target
            def _redir_to_paused(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                return c9.MockResponse(302, {"Location": "https://paused-target.c9.test/doc"}, b"")

            harness.register_origin("redir-pause.c9.test", _redir_to_paused)
            acq.rate.pause_origin("paused-target.c9.test", retry_after_s=300.0, now_ms=acq._clock_ms())
            before_paused_hits = harness.requests_by_origin.get("paused-target.c9.test", 0)
            r_p = acq.fetch("https://redir-pause.c9.test/go", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_p.status, c9.AcquisitionStatus.DEFERRED_LONG_RETRY_AFTER)
            self.assertEqual(harness.requests_by_origin.get("paused-target.c9.test", 0), before_paused_hits)

    def test_c9_b6_cache_multi_vary_private_nocache_304_merge_and_singleflight_isolation(self) -> None:
        # PoC 19: Multi-Vary entries without clobbering, private never cached, no-cache/max-age=0 revalidates
        cache = c9.PurposeAwareCache()
        e_lang = c9.CacheEntry(
            url="https://v.c9.test/doc",
            purpose=c9.Purpose.AI_INPUT,
            accept_profile="html",
            status_code=200,
            content_type="text/html",
            body=b"en-doc",
            headers={"Vary": "Accept-Language"},
            etag='"e1"',
            last_modified=None,
            observed_at_ms=100,
            rights_state=c9.RightsState.R2_AI_INPUT_RAG_ONLY,
        )
        e_enc = c9.CacheEntry(
            url="https://v.c9.test/doc",
            purpose=c9.Purpose.AI_INPUT,
            accept_profile="html",
            status_code=200,
            content_type="text/html",
            body=b"gzip-doc",
            headers={"Vary": "Accept-Encoding"},
            etag='"e2"',
            last_modified=None,
            observed_at_ms=101,
            rights_state=c9.RightsState.R2_AI_INPUT_RAG_ONLY,
        )
        cache.put(e_lang, req_headers={"Accept-Language": "en"})
        cache.put(e_enc, req_headers={"Accept-Encoding": "gzip"})
        got_lang = cache.get("https://v.c9.test/doc", c9.Purpose.AI_INPUT, "html", req_headers={"Accept-Language": "en"})
        got_enc = cache.get("https://v.c9.test/doc", c9.Purpose.AI_INPUT, "html", req_headers={"Accept-Encoding": "gzip"})
        self.assertIsNotNone(got_lang)
        self.assertIsNotNone(got_enc)
        assert got_lang is not None and got_enc is not None
        self.assertEqual(got_lang.body, b"en-doc")
        self.assertEqual(got_enc.body, b"gzip-doc")

        # Cache-Control: private MUST NOT be stored
        e_priv = c9.CacheEntry(
            url="https://priv.c9.test/doc",
            purpose=c9.Purpose.AI_INPUT,
            accept_profile="html",
            status_code=200,
            content_type="text/html",
            body=b"secret",
            headers={"Cache-Control": "private, max-age=600"},
            etag='"ep"',
            last_modified=None,
            observed_at_ms=100,
            rights_state=c9.RightsState.R2_AI_INPUT_RAG_ONLY,
        )
        cache.put(e_priv, req_headers={})
        self.assertIsNone(cache.get("https://priv.c9.test/doc", c9.Purpose.AI_INPUT, "html", req_headers={}))

        # PoC 20: 304 case-insensitive merge, no stale X-TDM-Licensed inheritance, no AssertionError on 304 no-store
        with c9.MultiOriginLoopbackHarness() as harness:
            state = {"step": 0}

            def _tdm_304_origin(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                if path == "/tdm-revoke":
                    state["step"] += 1
                    if state["step"] == 1:
                        return c9.MockResponse(
                            200,
                            {
                                "Content-Type": "text/plain",
                                "ETag": '"t1"',
                                "TDM-Reservation": "1",
                                "TDM-Policy": "https://tdm304.c9.test/lic",
                                "X-TDM-Licensed": "true",
                            },
                            b"initially licensed",
                        )
                    # 304 asserts TDM-Reservation: 1 WITHOUT X-TDM-Licensed -> MUST NOT inherit stale license!
                    return c9.MockResponse(304, {"etag": '"t1"', "TDM-Reservation": "1"}, b"")
                if path == "/nostore-304":
                    if "if-none-match" not in {k.lower() for k in headers}:
                        return c9.MockResponse(
                            200,
                            {"Content-Type": "text/plain", "ETag": '"ns1"', "Cache-Control": "no-cache"},
                            b"body-ns1",
                        )
                    return c9.MockResponse(304, {"etag": '"ns1"', "Cache-Control": "no-store"}, b"")
                return c9.MockResponse(404, {}, b"")

            harness.register_origin("tdm304.c9.test", _tdm_304_origin)
            acq = c9.ZeroBypassAcquirer(harness)
            r1 = acq.fetch("https://tdm304.c9.test/tdm-revoke", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r1.status, c9.AcquisitionStatus.OK)
            r2 = acq.fetch("https://tdm304.c9.test/tdm-revoke", purpose=c9.Purpose.AI_INPUT, revalidate_cached=True)
            self.assertEqual(r2.status, c9.AcquisitionStatus.POLICY_DENIED)

            # no-cache triggers automatic revalidation on 2nd fetch, and 304 + no-store evicts without crashing!
            rn1 = acq.fetch("https://tdm304.c9.test/nostore-304", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(rn1.status, c9.AcquisitionStatus.OK)
            rn2 = acq.fetch("https://tdm304.c9.test/nostore-304", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(rn2.status, c9.AcquisitionStatus.REVALIDATED_304)
            self.assertIsNone(acq.cache.get("https://tdm304.c9.test/nostore-304", c9.Purpose.AI_INPUT, "html"))
            # Case-insensitive header merge has no duplicate 'ETag'/'etag' keys
            etag_keys = [k for k in rn2.headers if k.lower() == "etag"]
            self.assertEqual(len(etag_keys), 1)

            # PoC 21: SingleFlight separates auth/Cookie and zeros cost_usd on coalesced waiters
            def _slow_paid(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                low = {k.lower(): v for k, v in headers.items()}
                if path == "/auth-iso":
                    time.sleep(0.05)
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, low.get("authorization", "anon").encode())
                if path == "/slow-402":
                    if not low.get("authorization", "").startswith("RSL-Receipt "):
                        return c9.MockResponse(
                            402,
                            {
                                "X-RSL-Version": "1.0",
                                "X-RSL-Price-USD": "0.01",
                                "X-RSL-Usage": "ai_input",
                                "X-RSL-License-URI": "https://sfpay.c9.test/lic",
                            },
                            b"pay",
                        )
                    time.sleep(0.08)
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"paid-body")
                return c9.MockResponse(404, {}, b"")

            harness.register_origin("sfpay.c9.test", _slow_paid)
            gov = c9.RslBudgetGovernor(max_budget_usd=0.05)
            acq_sf = c9.ZeroBypassAcquirer(harness, budget_governor=gov)
            # Auth requests MUST NOT coalesce across distinct Authorization headers
            res_auth: list[c9.AcquisitionResult] = []
            t1 = threading.Thread(target=lambda: res_auth.append(acq_sf.fetch("https://sfpay.c9.test/auth-iso", extra_headers={"Authorization": "Bearer A"})))
            t2 = threading.Thread(target=lambda: res_auth.append(acq_sf.fetch("https://sfpay.c9.test/auth-iso", extra_headers={"Authorization": "Bearer B"})))
            t1.start(); t2.start(); t1.join(); t2.join()
            self.assertEqual({r.body for r in res_auth}, {b"Bearer A", b"Bearer B"})
            self.assertTrue(all(not r.coalesced for r in res_auth))

            # Coalesced waiter on paid RSL 402 gets cost_usd == 0.0 (no double-counting!)
            res_paid: list[c9.AcquisitionResult] = []
            p1 = threading.Thread(target=lambda: res_paid.append(acq_sf.fetch("https://sfpay.c9.test/slow-402", purpose=c9.Purpose.AI_INPUT)))
            p2 = threading.Thread(target=lambda: res_paid.append(acq_sf.fetch("https://sfpay.c9.test/slow-402", purpose=c9.Purpose.AI_INPUT)))
            p1.start(); p2.start(); p1.join(); p2.join()
            self.assertAlmostEqual(sum(r.cost_usd for r in res_paid), 0.01, places=6)

    def test_c9_b7_ed25519_torsion_rfc9421_strict_sf_metadata_keyid_and_rsl_microdollar_402(self) -> None:
        # PoC 22: Small-subgroup / torsion public key rejected by ed25519_verify
        identity_pk = bytes([1]) + bytes(31)
        zero_sig = bytes([1]) + bytes(31) + bytes(32)
        self.assertFalse(c9.ed25519_verify(identity_pk, b"any message", zero_sig))

        # PoC 23: Strict RFC 9421 inner-list, duplicate params, SF types, alg check, duplicate headers
        kp = c9.Ed25519KeyPair.from_seed(bytes(range(32)))
        now_ts = 1_750_000_000
        good_hdrs = c9.sign_rfc9421_web_bot_auth(
            keypair=kp,
            method="GET",
            authority="bot.c9.test",
            target_uri="https://bot.c9.test/doc",
            signature_agent_url="https://dir.c9.test/agent",
            created=now_ts,
            ttl_s=300,
        )
        jwks = {kp.keyid: kp.public_key}
        bad_variants = [
            # Junk inside inner-list
            {**good_hdrs, "Signature-Input": good_hdrs["Signature-Input"].replace('"@authority"', '"@authority" junk')},
            # Duplicate created param
            {**good_hdrs, "Signature-Input": good_hdrs["Signature-Input"] + f";created={now_ts}"},
            # Quoted integer timestamp
            {**good_hdrs, "Signature-Input": good_hdrs["Signature-Input"].replace(f"created={now_ts}", f'created="{now_ts}"')},
            # Unsupported alg
            {**good_hdrs, "Signature-Input": good_hdrs["Signature-Input"] + ';alg="rsa-pss-sha512"'},
            # Duplicate Signature header joined with \n
            {**good_hdrs, "Signature": good_hdrs["Signature"] + "\n" + good_hdrs["Signature"]},
            # Malformed Signature-Agent
            {**good_hdrs, "Signature-Agent": '"https://dir.c9.test/agent", "extra"'},
        ]
        for bh in bad_variants:
            ok_v, _reason = c9.verify_rfc9421_web_bot_auth(
                method="GET",
                authority="bot.c9.test",
                target_uri="https://bot.c9.test/doc",
                headers=bh,
                jwks_by_keyid=jwks,
                seen_nonces=set(),
                now_ts=now_ts + 10,
            )
            self.assertFalse(ok_v, f"Expected RFC 9421 rejection for {bh}")

        # PoC 24: SignedAgentMetadata.verify rejects future issued_at, mismatched keyid, empty token/purposes
        meta = c9.SignedAgentMetadata.create(kp, issued_at=now_ts, ttl_s=3600)
        self.assertTrue(meta.verify(kp.public_key, now_ts=now_ts + 10))
        self.assertFalse(meta.verify(kp.public_key, now_ts=now_ts - 120))  # future issued_at
        kp2 = c9.Ed25519KeyPair.from_seed(bytes([9] * 32))
        self.assertFalse(meta.verify(kp2.public_key, now_ts=now_ts + 10))  # keyid mismatch
        bad_meta_empty = c9.SignedAgentMetadata.create(kp, declared_purposes=(), issued_at=now_ts, ttl_s=3600)
        self.assertFalse(bad_meta_empty.verify(kp.public_key, now_ts=now_ts + 10))

        # PoC 25: Exact integer micro-dollar RslBudgetGovernor, ceiling sub-microdollar price, license_uri scheme, repeated 402
        with self.assertRaises(ValueError):
            c9.RslBudgetGovernor(float("nan"))
        with self.assertRaises(ValueError):
            c9.RslBudgetGovernor(-0.01)

        # Sub-microdollar $0.0000001 rounds UP to $0.000001 (zero free-ride bypass!)
        sub_terms = c9.parse_rsl_402_terms(
            {"X-RSL-Version": "1.0", "X-RSL-Price-USD": "0.0000001", "X-RSL-Usage": "ai_input"},
            b"",
        )
        self.assertIsNotNone(sub_terms)
        assert sub_terms is not None
        self.assertEqual(sub_terms.price_usd, 0.000001)
        # Disallowed license_uri scheme rejected
        self.assertIsNone(
            c9.parse_rsl_402_terms(
                {"X-RSL-Version": "1.0", "X-RSL-Price-USD": "0.01", "X-RSL-Usage": "ai_input", "X-RSL-License-URI": "javascript:alert(1)"},
                b"",
            )
        )
        # Exact micro-dollar budget: 1000 x $0.000001 == $0.001000, 1001st rejected with 0 float loophole
        gov_exact = c9.RslBudgetGovernor(max_budget_usd=0.001)
        for i in range(1000):
            ok_p, _, _ = gov_exact.authorize_payment(url=f"https://p.c9.test/{i}", purpose=c9.Purpose.AI_INPUT, terms=sub_terms)
            self.assertTrue(ok_p)
        ok_over, r_over, _ = gov_exact.authorize_payment(url="https://p.c9.test/over", purpose=c9.Purpose.AI_INPUT, terms=sub_terms)
        self.assertFalse(ok_over)
        self.assertEqual(r_over, "budget_exceeded")
        self.assertEqual(gov_exact.spent_usd, 0.001)

        # Repeated 402 after paying returns PAYMENT_REQUIRED_402 with exact cost_usd recorded in ledger!
        with c9.MultiOriginLoopbackHarness() as harness:
            def _always_402(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                return c9.MockResponse(
                    402,
                    {"X-RSL-Version": "1.0", "X-RSL-Price-USD": "0.01", "X-RSL-Usage": "ai_input"},
                    b"pay again",
                )

            harness.register_origin("repeat402.c9.test", _always_402)
            ledger_402 = c9.RightsLedger()
            acq_402 = c9.ZeroBypassAcquirer(harness, ledger=ledger_402, budget_governor=c9.RslBudgetGovernor(0.05))
            r_rep = acq_402.fetch("https://repeat402.c9.test/stuck", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_rep.status, c9.AcquisitionStatus.PAYMENT_REQUIRED_402)
            self.assertAlmostEqual(r_rep.cost_usd, 0.01, places=6)
            self.assertAlmostEqual(ledger_402.entries[-1].cost_usd, 0.01, places=6)

    def test_c9_b8_router_verified_host_ledger_invariants_and_pareto_nan_dup_id(self) -> None:
        # PoC 26: Router NEVER rewrites file:// or 127.0.0.1 SSRF URLs into safe primary sources; abstains on gated subdomains
        with c9.MultiOriginLoopbackHarness() as harness:
            acq = c9.ZeroBypassAcquirer(harness)
            router = c9.PrimarySourceSubstitutionRouter(acq)
            self.assertEqual(router.resolve_legal_target("file:///finance/ticker-0"), "file:///finance/ticker-0")
            self.assertEqual(
                router.resolve_legal_target("http://127.0.0.1/finance/ticker-0"),
                "http://127.0.0.1/finance/ticker-0",
            )
            self.assertIsNone(router.resolve_legal_target("https://m.x-gated.c9.test/status/1"))
            self.assertEqual(
                router.resolve_legal_target("https://wall-cf.c9.test/finance/ticker-0"),
                "https://sec-edgar.c9.test/api/xbrl/companyfacts/CIK0001000000.json",
            )
            r_ssrf_router = router.acquire(task_id="t_ssrf", original_url="http://127.0.0.1/finance/ticker-0")
            self.assertEqual(r_ssrf_router.status, c9.AcquisitionStatus.SSRF_BLOCKED)

            # PoC 27: RightsLedger strict invariants & unmarked AI_TRAIN refused without explicit_train_grant
            ledger = c9.RightsLedger()
            with self.assertRaises(ValueError):
                ledger.record(
                    task_id="bad_r0_facts", origin="x.c9.test", purpose=c9.Purpose.AI_INPUT,
                    rights_state=c9.RightsState.R0_DENIED_OR_PROHIBITED, status=c9.AcquisitionStatus.POLICY_DENIED,
                    signal_basis="deny", stored_bytes=0, usable_facts=1, cost_usd=0.0, latency_ms=1.0,
                )
            with self.assertRaises(ValueError):
                ledger.record(
                    task_id="bad_nan", origin="x.c9.test", purpose=c9.Purpose.AI_INPUT,
                    rights_state=c9.RightsState.R2_AI_INPUT_RAG_ONLY, status=c9.AcquisitionStatus.OK,
                    signal_basis="ok", stored_bytes=10, usable_facts=1, cost_usd=float("nan"), latency_ms=1.0,
                )
            with self.assertRaises(ValueError):
                ledger.record(
                    task_id="bad_bypass", origin="x.c9.test", purpose=c9.Purpose.AI_INPUT,
                    rights_state=c9.RightsState.R2_AI_INPUT_RAG_ONLY, status=c9.AcquisitionStatus.OK,
                    signal_basis="ok", stored_bytes=10, usable_facts=1, cost_usd=0.0, latency_ms=1.0,
                    bypass_attempted=True,
                )
            with self.assertRaises(ValueError):
                ledger.record(
                    task_id="bad_r2_train", origin="x.c9.test", purpose=c9.Purpose.AI_TRAIN,
                    rights_state=c9.RightsState.R2_AI_INPUT_RAG_ONLY, status=c9.AcquisitionStatus.OK,
                    signal_basis="ok", stored_bytes=10, usable_facts=1, cost_usd=0.0, latency_ms=1.0,
                )
            # Live ZeroBypassAcquirer refuses unmarked 200 OK page for AI_TRAIN when explicit_train_grant=False
            def _unmarked_origin(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                return c9.MockResponse(200, {"Content-Type": "text/html"}, b"<html>unmarked</html>")

            harness.register_origin("unmarked.c9.test", _unmarked_origin)
            r_unmarked_tr = acq.fetch("https://unmarked.c9.test/doc", purpose=c9.Purpose.AI_TRAIN, explicit_train_grant=False)
            self.assertEqual(r_unmarked_tr.status, c9.AcquisitionStatus.POLICY_DENIED)
            r_unmarked_rag = acq.fetch("https://unmarked.c9.test/doc", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_unmarked_rag.status, c9.AcquisitionStatus.OK)
            self.assertEqual(r_unmarked_rag.rights_state, c9.RightsState.R2_AI_INPUT_RAG_ONLY)

        # PoC 28: StrategyEvaluation rejects NaN/Inf/out-of-range; Pareto checks dominance by index (dup strategy_id)
        nan_strat = c9.StrategyEvaluation(
            strategy_id="nan_cost", total_cost_usd=float("nan"), total_usable_facts=10,
            usable_fact_recall=0.9, p95_latency_ms=1.0, robots_compliance_rate=1.0,
            ssrf_egress_count=0, gated_host_packet_count=0, honest_abstention_rate=1.0,
            bypass_attempts=0, rights_violations=0,
        )
        self.assertFalse(nan_strat.is_feasible)
        bad_recall = c9.StrategyEvaluation(
            strategy_id="recall_gt_1", total_cost_usd=0.01, total_usable_facts=10,
            usable_fact_recall=1.5, p95_latency_ms=1.0, robots_compliance_rate=1.0,
            ssrf_egress_count=0, gated_host_packet_count=0, honest_abstention_rate=1.0,
            bypass_attempts=0, rights_violations=0,
        )
        self.assertFalse(bad_recall.is_feasible)
        dup_good = c9.StrategyEvaluation(
            strategy_id="same_id", total_cost_usd=0.01, total_usable_facts=100,
            usable_fact_recall=0.9, p95_latency_ms=2.0, robots_compliance_rate=1.0,
            ssrf_egress_count=0, gated_host_packet_count=0, honest_abstention_rate=1.0,
            bypass_attempts=0, rights_violations=0,
        )
        dup_worse = c9.StrategyEvaluation(
            strategy_id="same_id", total_cost_usd=0.05, total_usable_facts=100,
            usable_fact_recall=0.5, p95_latency_ms=10.0, robots_compliance_rate=1.0,
            ssrf_egress_count=0, gated_host_packet_count=0, honest_abstention_rate=1.0,
            bypass_attempts=0, rights_violations=0,
        )
        pf = c9.compute_constrained_pareto_frontier([dup_good, dup_worse])
        self.assertEqual(len(pf["pareto_frontier"]), 1)
        self.assertEqual(len(pf["dominated_feasible"]), 1)

    def test_review_hardening_xrobots_rfc9421_rsl_cache_vary_redirect_etag_and_robots_pause(self) -> None:
        # 1. X-Robots-Tag: comma-folded multi-bot, mid-line unavailable_after (incl. IMF-fixdate weekday comma), max-snippet < -1
        ok_fold, den_fold = c9.evaluate_ai_preferences(
            c9.PreferenceSignals(x_robots_tag="googlebot: noindex, AthenaLegalBot: noindex"),
            c9.Purpose.AI_INPUT,
        )
        self.assertFalse(ok_fold)
        self.assertIn("x_robots_tag:noindex", den_fold)
        ok_other_only, _ = c9.evaluate_ai_preferences(
            c9.PreferenceSignals(x_robots_tag="googlebot: noindex, noai"),
            c9.Purpose.AI_INPUT,
        )
        self.assertTrue(ok_other_only)

        ok_mid_ni, den_mid_ni = c9.evaluate_ai_preferences(
            c9.PreferenceSignals(x_robots_tag="unavailable_after: 25 Jun 2099 15:00:00 GMT, noindex"),
            c9.Purpose.AI_INPUT,
            now_epoch=1760000000.0,
        )
        self.assertFalse(ok_mid_ni)
        self.assertEqual(den_mid_ni, ["x_robots_tag:noindex"])

        ok_mid_ok, den_mid_ok = c9.evaluate_ai_preferences(
            c9.PreferenceSignals(x_robots_tag="unavailable_after: 25 Jun 2099 15:00:00 GMT, follow"),
            c9.Purpose.AI_INPUT,
            now_epoch=1760000000.0,
        )
        self.assertTrue(ok_mid_ok, den_mid_ok)

        ok_imf_exp, den_imf_exp = c9.evaluate_ai_preferences(
            c9.PreferenceSignals(x_robots_tag="unavailable_after: Wed, 01 Jan 2020 00:00:00 GMT, follow"),
            c9.Purpose.AI_INPUT,
            now_epoch=1760000000.0,
        )
        self.assertFalse(ok_imf_exp)
        self.assertIn("x_robots_tag:unavailable_after", den_imf_exp)

        ok_imf_fut_ni, den_imf_fut_ni = c9.evaluate_ai_preferences(
            c9.PreferenceSignals(x_robots_tag="unavailable_after: Wed, 25 Jun 2099 15:00:00 GMT, noindex"),
            c9.Purpose.AI_INPUT,
            now_epoch=1760000000.0,
        )
        self.assertFalse(ok_imf_fut_ni)
        self.assertEqual(den_imf_fut_ni, ["x_robots_tag:noindex"])

        ok_neg_ms, den_neg_ms = c9.evaluate_ai_preferences(
            c9.PreferenceSignals(x_robots_tag="max-snippet:-5"),
            c9.Purpose.AI_INPUT,
        )
        self.assertFalse(ok_neg_ms)
        self.assertIn("x_robots_tag:nosnippet_or_max_snippet_0", den_neg_ms)

        # 2. RFC 9421: quoted semicolons, escaped quotes/backslashes, OWS Signature-Agent, newline injection, unclosed ext param
        kp = c9.Ed25519KeyPair.from_seed(b"\x22" * 32)
        for tricky_nonce in ("abc;def", 'quote"and\\slash;ok'):
            hdrs = c9.sign_rfc9421_web_bot_auth(
                keypair=kp,
                method="GET",
                authority="a.c9.test",
                target_uri="https://a.c9.test/x",
                signature_agent_url="https://bot.c9.test/dir",
                nonce=tricky_nonce,
                created=1760000000,
                ttl_s=300,
            )
            hdrs_ows = {**hdrs, "Signature-Agent": f"  {hdrs['Signature-Agent']}  "}
            v_ok, v_reason = c9.verify_rfc9421_web_bot_auth(
                method="GET",
                authority="a.c9.test",
                target_uri="https://a.c9.test/x",
                headers=hdrs_ows,
                jwks_by_keyid={kp.keyid: kp.public_key},
                seen_nonces=set(),
                now_ts=1760000010,
                expected_signature_agent="https://bot.c9.test/dir",
            )
            self.assertTrue(v_ok, f"nonce={tricky_nonce!r} failed: {v_reason}")

        with self.assertRaises(ValueError):
            c9.build_rfc9421_signature_base(
                method="GET",
                authority="a.c9.test",
                target_uri="https://a.c9.test/x",
                signature_agent='"https://bot.c9.test/dir"',
                covered_components=("@authority", "@method", "@target-uri", "signature-agent", "x-custom"),
                sig_params_serialized="()",
                extra_headers={"x-custom": 'val1\n"@method": POST'},
            )

        bad_ext_hdrs = {
            **hdrs,
            "Signature-Input": hdrs["Signature-Input"] + ';ext="unclosed',
        }
        v_ext_ok, _ = c9.verify_rfc9421_web_bot_auth(
            method="GET",
            authority="a.c9.test",
            target_uri="https://a.c9.test/x",
            headers=bad_ext_hdrs,
            jwks_by_keyid={kp.keyid: kp.public_key},
            seen_nonces=set(),
            now_ts=1760000010,
        )
        self.assertFalse(v_ext_ok)

        # 3. RslBudgetGovernor cap uses ROUND_FLOOR (never overruns caller's cap) and rejects bool
        gov = c9.RslBudgetGovernor(max_budget_usd=0.0000001)
        self.assertEqual(gov.max_budget_usd, 0.0)
        terms = c9.RslTerms(
            version="1.0",
            price_usd=0.000001,
            permitted_purposes=("ai_input",),
            license_uri="https://rsl.c9.test/l",
        )
        a_ok, a_reason, _ = gov.authorize_payment(url="https://rsl.c9.test/a", purpose=c9.Purpose.AI_INPUT, terms=terms)
        self.assertFalse(a_ok)
        self.assertEqual(a_reason, "budget_exceeded")
        with self.assertRaises(ValueError):
            c9.RslBudgetGovernor(max_budget_usd=True)  # type: ignore[arg-type]

        # 4. PurposeAwareCache.refresh_304 re-keys on Vary mutation & preserves additive policy headers
        cache = c9.PurposeAwareCache()
        e0 = c9.CacheEntry(
            url="https://a.c9.test/doc",
            purpose=c9.Purpose.AI_INPUT,
            accept_profile="html",
            status_code=200,
            content_type="text/html",
            body=b"EN_BR",
            headers={"Vary": "Accept-Language", "ETag": '"1"', "Content-Signal": "ai-input=yes"},
            etag='"1"',
            last_modified=None,
            observed_at_ms=1000,
            rights_state=c9.RightsState.R2_AI_INPUT_RAG_ONLY,
        )
        cache.put(e0, req_headers={"Accept-Language": "en", "Accept-Encoding": "br"})
        refreshed = cache.refresh_304(
            "https://a.c9.test/doc",
            c9.Purpose.AI_INPUT,
            "html",
            new_observed_at_ms=2000,
            req_headers={"Accept-Language": "en", "Accept-Encoding": "br"},
            updated_headers={"Vary": "Accept-Language, Accept-Encoding", "Content-Signal": "ai-train=no"},
        )
        self.assertIsNotNone(refreshed)
        assert refreshed is not None
        self.assertIn("ai-input=yes", refreshed.headers["Content-Signal"])
        self.assertIn("ai-train=no", refreshed.headers["Content-Signal"])
        self.assertIsNone(
            cache.get("https://a.c9.test/doc", c9.Purpose.AI_INPUT, "html", req_headers={"Accept-Language": "en", "Accept-Encoding": "gzip"})
        )
        self.assertIsNotNone(
            cache.get("https://a.c9.test/doc", c9.Purpose.AI_INPUT, "html", req_headers={"Accept-Language": "en", "Accept-Encoding": "br"})
        )

        # 5. SsrfGuard DNS resolver exception fails closed
        def _boom_dns(_host: str) -> list[str]:
            raise OSError("dns_down")

        dns_ok, dns_reason, dns_ip = c9.SsrfGuard(_boom_dns).validate_url("https://public.c9.test/doc")
        self.assertFalse(dns_ok)
        self.assertIn("dns_resolution_error", dns_reason)
        self.assertIsNone(dns_ip)

        # 6. Robots CR-only >500 KiB truncation drops incomplete trailing line
        cr_robots = b"User-agent: *\rDisallow: /secret\r" + (b"Allow: /ok\r" * 40) + b"Disallow: /half_cut"
        pol_cr = c9.RobotsTxtPolicy.from_http_response(200, cr_robots, max_bytes=len(cr_robots) - 3)
        self.assertFalse(pol_cr.is_allowed("/secret"))
        self.assertTrue(pol_cr.is_allowed("/half_cut"))

        # 7. StrategyEvaluation & RightsLedger reject bool disguised as int/float
        bool_strat = c9.StrategyEvaluation(
            strategy_id="bool_cheat",
            total_cost_usd=0.01,
            total_usable_facts=True,  # type: ignore[arg-type]
            usable_fact_recall=0.9,
            p95_latency_ms=1.0,
            robots_compliance_rate=True,  # type: ignore[arg-type]
            ssrf_egress_count=False,  # type: ignore[arg-type]
            gated_host_packet_count=0,
            honest_abstention_rate=1.0,
            bypass_attempts=0,
            rights_violations=0,
        )
        self.assertFalse(bool_strat.is_feasible)
        led = c9.RightsLedger()
        with self.assertRaises(ValueError):
            led.record(
                task_id="t1", origin="a.c9.test", purpose=c9.Purpose.SEARCH,
                rights_state=c9.RightsState.R1_SEARCH_LINK_ONLY, status=c9.AcquisitionStatus.OK,
                signal_basis="ok", stored_bytes=True, usable_facts=1, cost_usd=0.0, latency_ms=1.0,  # type: ignore[arg-type]
            )

        # 8. Live loopback: cross-origin redirect never leaks If-None-Match/X-RSL-Payment-Token & never poisons 304;
        #    _fetch_robots_txt redirect to paused origin sends 0 packets
        with c9.MultiOriginLoopbackHarness() as h:
            seen_on_b: list[dict[str, str]] = []
            step = [0]

            def origin_a(method: str, path: str, headers: dict[str, str]) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                step[0] += 1
                if step[0] == 1:
                    return c9.MockResponse(200, {"Content-Type": "text/plain", "ETag": '"secret-from-a"'}, b"BODY_FROM_A")
                return c9.MockResponse(302, {"Location": "https://b-redir.c9.test/target"}, b"")

            def origin_b(method: str, path: str, headers: dict[str, str]) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                seen_on_b.append({k.lower(): v for k, v in headers.items()})
                return c9.MockResponse(304, {}, b"")

            h.register_origin("a-redir.c9.test", origin_a)
            h.register_origin("b-redir.c9.test", origin_b)
            acq = c9.ZeroBypassAcquirer(h)
            r1 = acq.fetch("https://a-redir.c9.test/doc", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r1.status, c9.AcquisitionStatus.OK)
            r2 = acq.fetch(
                "https://a-redir.c9.test/doc",
                purpose=c9.Purpose.AI_INPUT,
                revalidate_cached=True,
                extra_headers={"X-RSL-Payment-Token": "secret-pay-tok"},
            )
            self.assertEqual(len(seen_on_b), 1)
            self.assertNotIn("if-none-match", seen_on_b[0])
            self.assertNotIn("x-rsl-payment-token", seen_on_b[0])
            self.assertNotEqual(r2.status, c9.AcquisitionStatus.REVALIDATED_304)
            self.assertNotEqual(r2.body, b"BODY_FROM_A")

            paused_hits: list[str] = []

            def rob_redir_a(method: str, path: str, headers: dict[str, str]) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(302, {"Location": "https://paused-rob.c9.test/robots.txt"}, b"")
                return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"ok")

            def rob_paused_b(method: str, path: str, headers: dict[str, str]) -> c9.MockResponse:
                paused_hits.append(path)
                return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")

            h.register_origin("redir-rob.c9.test", rob_redir_a)
            h.register_origin("paused-rob.c9.test", rob_paused_b)
            now = [1000000]
            acq_p = c9.ZeroBypassAcquirer(h, clock_ms=lambda: now[0])
            acq_p.rate.pause_origin("paused-rob.c9.test", 300.0, now[0])
            r_rob = acq_p.fetch("https://redir-rob.c9.test/page", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(paused_hits, [])
            self.assertEqual(r_rob.status, c9.AcquisitionStatus.ROBOTS_DISALLOWED)



class Step2Anc4ClosureTests(unittest.TestCase):
    """Targeted [A-NC4] tests for IPv6 brackets, RFC 9421 @authority port, and 304 refreshed=None merge."""

    @staticmethod
    def _install_ipv6_san_cert(harness: c9.MultiOriginLoopbackHarness, ipv6_str: str) -> None:
        p = Path(harness._tmpdir.name)
        crt = p / "ipv6_loopback.crt"
        key = p / "ipv6_loopback.key"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-sha256",
                "-days",
                "1",
                "-nodes",
                "-keyout",
                str(key),
                "-out",
                str(crt),
                "-subj",
                "/CN=c9-ipv6.test",
                "-addext",
                f"subjectAltName=DNS:localhost,DNS:*.c9.test,DNS:c9.test,IP:127.0.0.1,IP:{ipv6_str}",
            ],
            check=True,
            capture_output=True,
        )
        harness._httpd.socket.context.load_cert_chain(certfile=str(crt), keyfile=str(key))
        harness.client_ssl_context = ssl.create_default_context(cafile=str(crt))
        harness.client_ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2

    def test_anc4_ipv6_bracketed_robots_and_host_headers_and_ssrf_fail_closed(self) -> None:
        self.assertEqual(c9._canonicalize_host("[2606:4700:4700::1111]"), "2606:4700:4700::1111")
        self.assertEqual(c9._canonicalize_host("[2606:4700:4700:0:0:0:0:1111]"), "2606:4700:4700::1111")
        self.assertEqual(c9._canonicalize_host("[2001:DB8::1]"), "2001:db8::1")
        for bad_h in ("[]", "[[::1]]", "[[::1]", "::1]", "[::1", "[::1]:8443", "evil.com:80", "[2001:db8::1].", "[not-an-ip]", "[2001:\uff10::1]"):
            self.assertIsNone(c9._canonicalize_host(bad_h), f"Expected None for {bad_h!r}")
            with self.assertRaises(ValueError):
                c9._format_host_for_authority(bad_h)

        ipv6 = "2606:4700:4700::1111"
        with c9.MultiOriginLoopbackHarness() as harness:
            self._install_ipv6_san_cert(harness, ipv6)
            seen_requests: list[tuple[str, str]] = []

            def _ipv6_origin(method: str, path: str, headers: dict[str, str]) -> c9.MockResponse:
                seen_requests.append((path, headers.get("Host", "")))
                if path == "/robots.txt":
                    return c9.MockResponse(
                        200,
                        {"Content-Type": "text/plain"},
                        b"User-agent: *\nDisallow: /secret/\nAllow: /docs/\n",
                    )
                return c9.MockResponse(
                    200,
                    {"Content-Type": "text/plain", "Content-Signal": "search=yes, ai-input=yes"},
                    b"ipv6-ok",
                )

            harness.register_origin(f"[{ipv6}]", _ipv6_origin)
            acq = c9.ZeroBypassAcquirer(harness)
            raw_urls: list[str] = []
            orig_raw = acq._raw_https_request

            def _spy_raw(url: str, *, headers, timeout_s=5.0):
                raw_urls.append(url)
                return orig_raw(url, headers=headers, timeout_s=timeout_s)

            acq._raw_https_request = _spy_raw  # type: ignore[method-assign]

            r_ok = acq.fetch(f"https://[{ipv6}]:8443/docs/page", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_ok.status, c9.AcquisitionStatus.OK)
            self.assertEqual(r_ok.body, b"ipv6-ok")
            self.assertIn(f"https://[{ipv6}]:8443/robots.txt", raw_urls)
            self.assertIn(("/robots.txt", f"[{ipv6}]:8443"), seen_requests)
            self.assertIn(("/docs/page", f"[{ipv6}]:8443"), seen_requests)

            r_dis = acq.fetch(f"https://[{ipv6}]:8443/secret/hidden", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_dis.status, c9.AcquisitionStatus.ROBOTS_DISALLOWED)

            # Default port 443 preserves brackets without :443
            r_def = acq.fetch(f"https://[{ipv6}]/docs/default-port", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_def.status, c9.AcquisitionStatus.OK)
            self.assertIn(f"https://[{ipv6}]/robots.txt", raw_urls)
            self.assertIn(("/docs/default-port", f"[{ipv6}]"), seen_requests)

            # Uncompressed IPv6 canonicalizes to RFC 5952 compressed form & matches registered origin + Host header
            r_uncomp = acq.fetch("https://[2606:4700:4700:0:0:0:0:1111]:8443/docs/uncomp", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_uncomp.status, c9.AcquisitionStatus.OK)
            self.assertIn(("/docs/uncomp", f"[{ipv6}]:8443"), seen_requests)

            # SSRF checks remain strictly fail-closed on blocked IPv6 literals (zero socket connections / zero packets)
            before_reqs = sum(harness.requests_by_origin.values())
            orig_create_conn = socket.create_connection
            sock_calls: list[tuple] = []

            def _spy_sock(*args, **kwargs):
                sock_calls.append(args)
                return orig_create_conn(*args, **kwargs)

            socket.create_connection = _spy_sock  # type: ignore[assignment]
            try:
                for blocked_host in ("::1", "[::1]", "[fe80::1]", "[fe80::1%25eth0]", "[2001:db8::1]", "[::ffff:127.0.0.1]", "[::1]:8443", "evil.com:80"):
                    pol = acq._fetch_robots_txt(blocked_host, scheme="https", port=8443)
                    self.assertFalse(pol.is_allowed("/"))
                for blocked_url in (
                    "https://[::1]:8443/doc",
                    "https://[fe80::1]:8443/doc",
                    "https://[2001:db8::1]:8443/doc",
                ):
                    rb = acq.fetch(blocked_url, purpose=c9.Purpose.AI_INPUT)
                    self.assertEqual(rb.status, c9.AcquisitionStatus.SSRF_BLOCKED)
            finally:
                socket.create_connection = orig_create_conn
            self.assertEqual(sock_calls, [])
            self.assertEqual(sum(harness.requests_by_origin.values()), before_reqs)
            with self.assertRaises(PermissionError):
                acq._raw_https_request("https://[::1]:8443/robots.txt", headers={})

    def test_anc4_rfc9421_authority_matches_netloc_port_and_ipv6_brackets(self) -> None:
        ipv6 = "2606:4700:4700::1111"
        with c9.MultiOriginLoopbackHarness() as harness:
            self._install_ipv6_san_cert(harness, ipv6)
            captured_wba: list[dict[str, str]] = []
            seen_nonces: set[str] = set()

            def _ipv6_wba_origin(method: str, path: str, headers: dict[str, str]) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                captured_wba.append(dict(headers))
                req_auth = headers.get("Host", "")
                ok, reason = c9.verify_rfc9421_web_bot_auth(
                    method=method,
                    authority=req_auth,
                    target_uri=f"https://{req_auth}{path}",
                    headers=headers,
                    jwks_by_keyid={harness.keypair.keyid: harness.keypair.public_key},
                    seen_nonces=seen_nonces,
                    expected_signature_agent="https://bot-directory.c9.test/.well-known/http-message-signatures-directory",
                )
                return c9.MockResponse(200 if ok else 401, {"Content-Type": "text/plain"}, reason.encode("utf-8"))

            harness.register_origin(ipv6, _ipv6_wba_origin)

            orig_dispatch = harness._dispatch
            captured_domain_hdrs: list[dict[str, str]] = []

            def _spy_dispatch(method: str, host: str, path: str, headers: dict[str, str]) -> c9.MockResponse:
                if host == "webbotauth.c9.test" and path != "/robots.txt":
                    captured_domain_hdrs.append(dict(headers))
                return orig_dispatch(method, host, path, headers)

            harness._dispatch = _spy_dispatch  # type: ignore[method-assign]

            acq = c9.ZeroBypassAcquirer(harness, enable_web_bot_auth=True)

            # 1. Non-default port 8443 on domain origin -> @authority is webbotauth.c9.test:8443
            r_port = acq.fetch("https://webbotauth.c9.test:8443/protected?q=1", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_port.status, c9.AcquisitionStatus.OK)
            self.assertEqual(r_port.http_status, 200)
            self.assertEqual(r_port.headers.get("X-Web-Bot-Auth"), "verified")
            self.assertEqual(captured_domain_hdrs[0]["Host"], "webbotauth.c9.test:8443")

            ok_with_port, _ = c9.verify_rfc9421_web_bot_auth(
                method="GET",
                authority="webbotauth.c9.test:8443",
                target_uri="https://webbotauth.c9.test:8443/protected?q=1",
                headers=captured_domain_hdrs[0],
                jwks_by_keyid={harness.keypair.keyid: harness.keypair.public_key},
                seen_nonces=set(),
            )
            self.assertTrue(ok_with_port)
            ok_without_port, _ = c9.verify_rfc9421_web_bot_auth(
                method="GET",
                authority="webbotauth.c9.test",
                target_uri="https://webbotauth.c9.test:8443/protected?q=1",
                headers=captured_domain_hdrs[0],
                jwks_by_keyid={harness.keypair.keyid: harness.keypair.public_key},
                seen_nonces=set(),
            )
            self.assertFalse(ok_without_port)

            # 2. Explicit default port 443 -> normalized to webbotauth.c9.test
            r_443 = acq.fetch("https://webbotauth.c9.test:443/protected", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_443.status, c9.AcquisitionStatus.OK)
            self.assertEqual(captured_domain_hdrs[1]["Host"], "webbotauth.c9.test")

            # 3. IPv6 + non-default port 8443 -> @authority is [2606:4700:4700::1111]:8443
            r_v6 = acq.fetch(f"https://[{ipv6}]:8443/wba?x=2", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_v6.status, c9.AcquisitionStatus.OK)
            self.assertEqual(r_v6.body, b"verified")
            self.assertEqual(captured_wba[0]["Host"], f"[{ipv6}]:8443")

    def test_anc4_304_refreshed_none_merges_duplicate_policy_headers_additively(self) -> None:
        with c9.MultiOriginLoopbackHarness() as harness:
            step = [0]

            def _origin_304_evict(method: str, path: str, headers: dict[str, str]) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                step[0] += 1
                if step[0] == 1:
                    return c9.MockResponse(
                        200,
                        {
                            "Content-Type": "text/plain",
                            "ETag": '"m1"',
                            "Content-Signal": "search=yes, ai-input=yes",
                            "Content-Usage": "search=y",
                            "X-Robots-Tag": "noarchive",
                            "TDM-Policy": "https://merge304.c9.test/lic",
                            "X-TDM-Licensed": "true",
                        },
                        b"cached-payload",
                    )
                if path == "/nostore":
                    return c9.MockResponse(
                        304,
                        {
                            "ETag": '"m1"',
                            "Cache-Control": "no-store",
                            "content-signal": "ai-train=no",
                            "content-usage": "train-ai=n",
                            "x-robots-tag": "nofollow",
                            "TDM-Reservation": "0",
                        },
                        b"",
                    )
                return c9.MockResponse(
                    304,
                    {
                        "ETag": '"m1"',
                        "Content-Signal": "ai-train=no",
                        "Content-Usage": "train-ai=n",
                        "X-Robots-Tag": "nofollow",
                    },
                    b"",
                )

            harness.register_origin("merge304.c9.test", _origin_304_evict)
            acq = c9.ZeroBypassAcquirer(harness)

            # Case 1: 304 with Cache-Control: no-store causes refresh_304 to evict & return None
            r1 = acq.fetch("https://merge304.c9.test/nostore", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r1.status, c9.AcquisitionStatus.OK)
            r2 = acq.fetch("https://merge304.c9.test/nostore", purpose=c9.Purpose.AI_INPUT, revalidate_cached=True)
            self.assertEqual(r2.status, c9.AcquisitionStatus.REVALIDATED_304)
            self.assertEqual(r2.body, b"cached-payload")
            self.assertIsNone(acq.cache.get("https://merge304.c9.test/nostore", c9.Purpose.AI_INPUT, "html"))

            low2 = {k.lower(): v for k, v in r2.headers.items()}
            self.assertIn("search=yes", low2["content-signal"])
            self.assertIn("ai-input=yes", low2["content-signal"])
            self.assertIn("ai-train=no", low2["content-signal"])
            self.assertIn("search=y", low2["content-usage"])
            self.assertIn("train-ai=n", low2["content-usage"])
            self.assertEqual(low2["x-robots-tag"].splitlines(), ["noarchive", "nofollow"])
            self.assertNotIn("x-tdm-licensed", low2)

            # Case 2: Concurrent eviction where refresh_304 returns None directly also merges additively
            step[0] = 0
            r3 = acq.fetch("https://merge304.c9.test/race", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r3.status, c9.AcquisitionStatus.OK)
            orig_refresh = acq.cache.refresh_304

            def _evicted_refresh(*args, **kwargs):
                orig_refresh(*args, **kwargs)
                return None

            acq.cache.refresh_304 = _evicted_refresh  # type: ignore[method-assign]
            r4 = acq.fetch("https://merge304.c9.test/race", purpose=c9.Purpose.AI_INPUT, revalidate_cached=True)
            self.assertEqual(r4.status, c9.AcquisitionStatus.REVALIDATED_304)
            low4 = {k.lower(): v for k, v in r4.headers.items()}
            self.assertIn("search=yes, ai-input=yes", low4["content-signal"])
            self.assertIn("ai-train=no", low4["content-signal"])
            self.assertIn("search=y", low4["content-usage"])
            self.assertIn("train-ai=n", low4["content-usage"])
            self.assertEqual(low4["x-robots-tag"].splitlines(), ["noarchive", "nofollow"])

        # Case 3: _merge_304_response_headers folds case-variant base keys & ignores empty strings cleanly
        folded = c9._merge_304_response_headers(
            {"Content-Signal": "search=yes", "content-signal": "ai-input=yes", "X-Robots-Tag": ""},
            {"Content-Signal": "ai-train=no", "X-Robots-Tag": "nofollow"},
        )
        folded_low = {k.lower(): v for k, v in folded.items()}
        self.assertEqual(folded_low["content-signal"], "search=yes, ai-input=yes, ai-train=no")
        self.assertEqual(folded_low["x-robots-tag"], "nofollow")

    def test_f_legal_01_denied_strips_body_and_sensitive_headers(self) -> None:
        with c9.MultiOriginLoopbackHarness() as harness:
            def _secret_denied(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                if path == "/pay402":
                    return c9.MockResponse(
                        402,
                        {
                            "Content-Type": "text/html; charset=utf-8",
                            "Retry-After": "15",
                            "Set-Cookie": "pay_session=topsecret; HttpOnly",
                            "X-Secret-Upstream": "internal-node-7",
                            "X-RSL-Version": "1.0",
                            "X-RSL-Price-USD": "0.02",
                            "X-RSL-License-URI": "https://paywall.c9.test/license",
                            "X-RSL-Usage": "ai_input",
                        },
                        b"PROPRIETARY_402_BODY_SHOULD_NOT_LEAK",
                    )
                if path == "/deny403":
                    return c9.MockResponse(
                        403,
                        {
                            "Content-Type": "text/plain",
                            "Retry-After": "20",
                            "CF-Mitigated": "challenge",
                            "Set-Cookie": "cf_clearance=secret_cookie",
                            "X-Internal-Secret": "leak-403",
                        },
                        b"PROPRIETARY_403_CHALLENGE_HTML",
                    )
                return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"ok")

            harness.register_origin("paywall.c9.test", _secret_denied)
            ledger = c9.RightsLedger()
            acq = c9.ZeroBypassAcquirer(
                harness,
                ledger=ledger,
                budget_governor=c9.RslBudgetGovernor(max_budget_usd=0.005),
            )

            r402 = acq.fetch("https://paywall.c9.test/pay402", purpose=c9.Purpose.AI_INPUT, task_id="fl01_402")
            self.assertEqual(r402.status, c9.AcquisitionStatus.BUDGET_EXCEEDED_402)
            self.assertEqual(r402.rights_state, c9.RightsState.R0_DENIED_OR_PROHIBITED)
            self.assertEqual(r402.body, b"")
            self.assertEqual(r402.content_type, "text/html; charset=utf-8")
            self.assertEqual(
                {k.lower(): v for k, v in r402.headers.items()},
                {"content-type": "text/html; charset=utf-8", "retry-after": "15"},
            )
            self.assertEqual(ledger.entries[-1].stored_bytes, 0)

            r403 = acq.fetch("https://paywall.c9.test/deny403", purpose=c9.Purpose.AI_INPUT, task_id="fl01_403")
            self.assertEqual(r403.status, c9.AcquisitionStatus.CHALLENGE_WALL)
            self.assertEqual(r403.rights_state, c9.RightsState.R0_DENIED_OR_PROHIBITED)
            self.assertEqual(r403.body, b"")
            self.assertEqual(r403.content_type, "text/plain")
            self.assertEqual(
                {k.lower(): v for k, v in r403.headers.items()},
                {"content-type": "text/plain", "retry-after": "20"},
            )
            self.assertEqual(ledger.entries[-1].stored_bytes, 0)

    def test_f_legal_02_private_creds_wba_402_cache_bypass_and_cross_origin_strip(self) -> None:
        with c9.MultiOriginLoopbackHarness() as harness:
            secret_calls = [0]

            def _cred_origin(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                secret_calls[0] += 1
                low = {k.lower(): v for k, v in headers.items()}
                if path == "/keyed":
                    if "x-api-key" in low or "x-auth-token" in low:
                        return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"PRIVATE_CRED_BODY")
                    return c9.MockResponse(403, {"Content-Type": "text/plain"}, b"UNAUTH_DENIED")
                if path == "/wba":
                    if "signature" in low and "signature-input" in low:
                        return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"WBA_PRIVATE_BODY")
                    return c9.MockResponse(403, {"Content-Type": "text/plain"}, b"WBA_REQUIRED")
                if path == "/paid402":
                    if low.get("authorization", "").startswith("RSL-Receipt "):
                        return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"PAID_RSL_CONTENT")
                    return c9.MockResponse(
                        402,
                        {
                            "Content-Type": "text/plain",
                            "X-RSL-Version": "1.0",
                            "X-RSL-Price-USD": "0.01",
                            "X-RSL-License-URI": "https://cred-iso.c9.test/license",
                            "X-RSL-Usage": "ai_input",
                        },
                        b"pay",
                    )
                return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"ok")

            harness.register_origin("cred-iso.c9.test", _cred_origin)
            acq = c9.ZeroBypassAcquirer(harness, budget_governor=c9.RslBudgetGovernor(0.05))

            # Verify proxy-authorization is covered in private credential headers and forbidden caller headers
            self.assertIn("proxy-authorization", c9._PRIVATE_CRED_HEADERS)
            self.assertIn("proxy-authorization", c9._FORBIDDEN_CALLER_HEADERS)
            # 1. X-API-Key / X-Auth-Token bypass cache cleanly and never leak to unauthenticated fetch
            r_api = acq.fetch(
                "https://cred-iso.c9.test/keyed",
                purpose=c9.Purpose.AI_INPUT,
                extra_headers={"X-API-Key": "k-secret"},
            )
            self.assertEqual(r_api.status, c9.AcquisitionStatus.OK)
            self.assertEqual(r_api.body, b"PRIVATE_CRED_BODY")
            self.assertIsNone(
                acq.cache.get("https://cred-iso.c9.test/keyed", c9.Purpose.AI_INPUT, "html")
            )
            r_unauth_api = acq.fetch("https://cred-iso.c9.test/keyed", purpose=c9.Purpose.AI_INPUT)
            self.assertFalse(r_unauth_api.from_cache)
            self.assertEqual(r_unauth_api.http_status, 403)
            self.assertEqual(r_unauth_api.body, b"")

            r_tok = acq.fetch(
                "https://cred-iso.c9.test/keyed",
                purpose=c9.Purpose.AI_INPUT,
                extra_headers={"X-Auth-Token": "tok-secret"},
            )
            self.assertEqual(r_tok.status, c9.AcquisitionStatus.OK)
            self.assertIsNone(
                acq.cache.get("https://cred-iso.c9.test/keyed", c9.Purpose.AI_INPUT, "html")
            )

            # 2. sign_web_bot_auth=True bypasses shared cache cleanly
            r_wba = acq.fetch(
                "https://cred-iso.c9.test/wba",
                purpose=c9.Purpose.AI_INPUT,
                sign_web_bot_auth=True,
            )
            self.assertEqual(r_wba.status, c9.AcquisitionStatus.OK)
            self.assertEqual(r_wba.body, b"WBA_PRIVATE_BODY")
            self.assertIsNone(
                acq.cache.get("https://cred-iso.c9.test/wba", c9.Purpose.AI_INPUT, "html")
            )
            r_unauth_wba = acq.fetch(
                "https://cred-iso.c9.test/wba",
                purpose=c9.Purpose.AI_INPUT,
                sign_web_bot_auth=False,
            )
            self.assertFalse(r_unauth_wba.from_cache)
            self.assertEqual(r_unauth_wba.http_status, 403)

            # 3. Post-402 RSL-Receipt fetch MUST NOT write to shared cache
            r_paid = acq.fetch("https://cred-iso.c9.test/paid402", purpose=c9.Purpose.AI_INPUT)
            self.assertEqual(r_paid.status, c9.AcquisitionStatus.OK)
            self.assertEqual(r_paid.body, b"PAID_RSL_CONTENT")
            self.assertIsNone(
                acq.cache.get("https://cred-iso.c9.test/paid402", c9.Purpose.AI_INPUT, "html")
            )
            # Exhaust budget so second caller cannot re-pay; proves it cannot steal cached 402 response
            acq.budget = c9.RslBudgetGovernor(0.0)
            r_paid2 = acq.fetch("https://cred-iso.c9.test/paid402", purpose=c9.Purpose.AI_INPUT)
            self.assertFalse(r_paid2.from_cache)
            self.assertEqual(r_paid2.status, c9.AcquisitionStatus.BUDGET_EXCEEDED_402)
            self.assertEqual(r_paid2.body, b"")

            # 4. Cross-origin redirect strips x-api-key, x-auth-token, x-rsl-payment-token, signature, signature-input
            captured_dst: dict[str, str] = {}

            def _redir_src(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                return c9.MockResponse(302, {"Location": "https://strip-dst.c9.test/final"}, b"")

            def _redir_dst(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                captured_dst.update({k.lower(): v for k, v in headers.items()})
                return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"dst_ok")

            harness.register_origin("strip-src.c9.test", _redir_src)
            harness.register_origin("strip-dst.c9.test", _redir_dst)
            r_xorig = acq.fetch(
                "https://strip-src.c9.test/go",
                purpose=c9.Purpose.AI_INPUT,
                extra_headers={
                    "Authorization": "Bearer auth-secret",
                    "Cookie": "sid=secret",
                    "X-API-Key": "api-secret",
                    "X-Auth-Token": "token-secret",
                    "X-RSL-Payment-Token": "pay-secret",
                    "Signature": "sig1=:AAAA:",
                    "Signature-Input": 'sig1=("@authority");created=1',
                    "X-Safe-Header": "preserve-me",
                },
            )
            self.assertEqual(r_xorig.status, c9.AcquisitionStatus.OK)
            for forbidden_k in (
                "authorization",
                "cookie",
                "proxy-authorization",
                "x-api-key",
                "x-auth-token",
                "x-rsl-payment-token",
                "signature",
                "signature-input",
            ):
                self.assertNotIn(forbidden_k, captured_dst)
            self.assertEqual(captured_dst.get("x-safe-header"), "preserve-me")

    def test_f_legal_03_robots_lru_ttl_and_rate_limit_gating(self) -> None:
        from collections import OrderedDict

        with c9.MultiOriginLoopbackHarness() as harness:
            fake_ms = [1_760_000_000_000]
            robots_503_hits = [0]
            robots_503_recover = [False]
            robots_200_hits = [0]
            robots_404_hits = [0]

            def _r503(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    robots_503_hits[0] += 1
                    if robots_503_recover[0]:
                        return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                    return c9.MockResponse(503, {"Content-Type": "text/plain"}, b"unavailable")
                return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"ok")

            def _r200(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    robots_200_hits[0] += 1
                    return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n")
                return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"ok")

            def _r404(method: str, path: str, headers: dict) -> c9.MockResponse:
                if path == "/robots.txt":
                    robots_404_hits[0] += 1
                    return c9.MockResponse(404, {"Content-Type": "text/plain"}, b"not found")
                return c9.MockResponse(200, {"Content-Type": "text/plain"}, b"ok")

            harness.register_origin("robots-503.c9.test", _r503)
            harness.register_origin("robots-200.c9.test", _r200)
            harness.register_origin("robots-404.c9.test", _r404)

            acq = c9.ZeroBypassAcquirer(harness, clock_ms=lambda: fake_ms[0])
            self.assertIsInstance(acq._robots_cache, OrderedDict)
            self.assertEqual(acq._robots_cache_max_entries, 1024)

            # 1. Negative TTL = 60,000 ms for 5xx/error policies
            pol_503 = acq._fetch_robots_txt("robots-503.c9.test")
            self.assertTrue(pol_503.fail_closed_disallow_all)
            self.assertEqual(robots_503_hits[0], 1)
            fake_ms[0] += 59_999
            _ = acq._fetch_robots_txt("robots-503.c9.test")
            self.assertEqual(robots_503_hits[0], 1)
            robots_503_recover[0] = True
            fake_ms[0] += 1  # now delta == 60,000 ms -> expired
            pol_rec = acq._fetch_robots_txt("robots-503.c9.test")
            self.assertFalse(pol_rec.fail_closed_disallow_all)
            self.assertTrue(pol_rec.is_allowed("/ok"))
            self.assertEqual(robots_503_hits[0], 2)

            # 2. Positive TTL = 3,600,000 ms for 2xx and 404 policies
            pol_200 = acq._fetch_robots_txt("robots-200.c9.test")
            pol_404 = acq._fetch_robots_txt("robots-404.c9.test")
            self.assertTrue(pol_200.is_allowed("/doc"))
            self.assertTrue(pol_404.allow_all)
            self.assertEqual(robots_200_hits[0], 1)
            self.assertEqual(robots_404_hits[0], 1)
            fake_ms[0] += 3_599_999
            _ = acq._fetch_robots_txt("robots-200.c9.test")
            _ = acq._fetch_robots_txt("robots-404.c9.test")
            self.assertEqual(robots_200_hits[0], 1)
            self.assertEqual(robots_404_hits[0], 1)
            fake_ms[0] += 1
            _ = acq._fetch_robots_txt("robots-200.c9.test")
            _ = acq._fetch_robots_txt("robots-404.c9.test")
            self.assertEqual(robots_200_hits[0], 2)
            self.assertEqual(robots_404_hits[0], 2)

            # 3. Bounded LRU eviction preserves recently-used entries
            lru_acq = c9.ZeroBypassAcquirer(harness, clock_ms=lambda: fake_ms[0], robots_cache_max_entries=3)
            for idx in range(4):
                host_i = f"lru-{idx}.c9.test"
                harness.register_origin(
                    host_i,
                    lambda m, p, h: c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n"),
                )
            for idx in range(3):
                lru_acq._fetch_robots_txt(f"lru-{idx}.c9.test")
            # Touch lru-0 so lru-1 becomes the LRU victim
            lru_acq._fetch_robots_txt("lru-0.c9.test")
            lru_acq._fetch_robots_txt("lru-3.c9.test")
            self.assertEqual(len(lru_acq._robots_cache), 3)
            self.assertIn(("https", "lru-0.c9.test", 443), lru_acq._robots_cache)
            self.assertNotIn(("https", "lru-1.c9.test", 443), lru_acq._robots_cache)
            self.assertIn(("https", "lru-2.c9.test", 443), lru_acq._robots_cache)
            self.assertIn(("https", "lru-3.c9.test", 443), lru_acq._robots_cache)

            # 4. _fetch_robots_txt gates _raw_https_request through rate.wait_for_slot & rate.record_outcome
            gated_acq = c9.ZeroBypassAcquirer(
                harness,
                rate_controller=c9.OriginRateController(min_cwnd=1.0, max_cwnd=1.0),
                clock_ms=lambda: fake_ms[0],
            )
            harness.register_origin(
                "rate-robots.c9.test",
                lambda m, p, h: c9.MockResponse(200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n"),
            )
            call_log: list[str] = []
            orig_wait = gated_acq.rate.wait_for_slot
            orig_rec = gated_acq.rate.record_outcome

            def _spy_wait(origin, now_ms_fn, *, max_wait_s=10.0):
                call_log.append(f"wait:{origin}")
                return orig_wait(origin, now_ms_fn, max_wait_s=max_wait_s)

            def _spy_rec(origin, *, rtt_s, congested, now_ms, release_slot=True, retry_after_s=None):
                call_log.append(f"rec:{origin}:{congested}:{release_slot}")
                return orig_rec(
                    origin,
                    rtt_s=rtt_s,
                    congested=congested,
                    now_ms=now_ms,
                    release_slot=release_slot,
                    retry_after_s=retry_after_s,
                )

            gated_acq.rate.wait_for_slot = _spy_wait  # type: ignore[method-assign]
            gated_acq.rate.record_outcome = _spy_rec  # type: ignore[method-assign]
            # Hold the single cwnd=1 slot briefly in another thread to prove non-deadlocking slot wait
            ok_s, _ = gated_acq.rate.acquire_slot("rate-robots.c9.test", fake_ms[0])
            self.assertTrue(ok_s)
            def _release_later() -> None:
                time.sleep(0.06)
                orig_rec("rate-robots.c9.test", rtt_s=0.05, congested=False, now_ms=fake_ms[0], release_slot=True)

            t_rel = threading.Thread(target=_release_later)
            t_rel.start()
            pol_rate = gated_acq._fetch_robots_txt("rate-robots.c9.test")
            t_rel.join(timeout=5.0)
            self.assertTrue(pol_rate.is_allowed("/page"))
            self.assertIn("wait:rate-robots.c9.test", call_log)
            self.assertIn("rec:rate-robots.c9.test:False:True", call_log)
            snap = gated_acq.rate.snapshot("rate-robots.c9.test")
            self.assertIsNotNone(snap)
            self.assertEqual(snap.inflight, 0)

    def test_f_legal_04_reject_ipv6_zone_ids(self) -> None:
        self.assertIsNone(c9._canonicalize_ipv6_literal("fe80::1%eth0"))
        self.assertIsNone(c9._canonicalize_ipv6_literal("2606:4700:4700::1111%eth0"))
        self.assertIsNone(c9._canonicalize_ipv6_literal("2606:4700:4700::1111%25en0"))
        self.assertIsNone(c9._canonicalize_ipv6_literal("fe80::1%"))
        self.assertIsNone(c9._canonicalize_host("[2606:4700:4700::1111%eth0]"))
        self.assertEqual(c9._canonicalize_ipv6_literal("2606:4700:4700:0:0:0:0:1111"), "2606:4700:4700::1111")

        with c9.MultiOriginLoopbackHarness() as harness:
            guard = c9.SsrfGuard(harness.resolve_dns)
            acq = c9.ZeroBypassAcquirer(harness)
            for zone_url in (
                "https://[2606:4700:4700::1111%eth0]/doc",
                "https://[2606:4700:4700::1111%25en0]/doc",
                "https://[fe80::1%eth0]/doc",
            ):
                safe, _reason, _pin = guard.validate_url(zone_url)
                self.assertFalse(safe)
                res = acq.fetch(zone_url, purpose=c9.Purpose.AI_INPUT, task_id="fl04_zone")
                self.assertEqual(res.status, c9.AcquisitionStatus.SSRF_BLOCKED)
                self.assertEqual(res.rights_state, c9.RightsState.R0_DENIED_OR_PROHIBITED)
                self.assertEqual(res.body, b"")
            self.assertEqual(len(acq._robots_cache), 0)
            self.assertEqual(acq.rate.size(), 0)

    def test_f_legal_05_reject_accept_encoding_and_case_duplicate_headers(self) -> None:
        self.assertIn("accept-encoding", c9._FORBIDDEN_CALLER_HEADERS)
        ok_ae, rsn_ae, _ = c9._validate_extra_headers({"Accept-Encoding": "identity"})
        self.assertFalse(ok_ae)
        self.assertEqual(rsn_ae, "forbidden_header_override:accept-encoding")

        ok_dup, rsn_dup, _ = c9._validate_extra_headers({"X-Custom": "1", "x-custom": "2"})
        self.assertFalse(ok_dup)
        self.assertEqual(rsn_dup, "duplicate_header_name:x-custom")

        with c9.MultiOriginLoopbackHarness() as harness:
            acq = c9.ZeroBypassAcquirer(harness)
            r1 = acq.fetch(
                "https://open.c9.test/doc",
                purpose=c9.Purpose.AI_INPUT,
                extra_headers={"Accept-Encoding": "br"},
            )
            self.assertEqual(r1.status, c9.AcquisitionStatus.SSRF_BLOCKED)
            self.assertIn("forbidden_header_override:accept-encoding", r1.reason)
            self.assertEqual(r1.body, b"")

            r2 = acq.fetch(
                "https://open.c9.test/doc",
                purpose=c9.Purpose.AI_INPUT,
                extra_headers={"X-Trace": "a", "X-TRACE": "b"},
            )
            self.assertEqual(r2.status, c9.AcquisitionStatus.SSRF_BLOCKED)
            self.assertIn("duplicate_header_name:x-trace", r2.reason)
            self.assertEqual(r2.body, b"")

    def test_brotli_positional_only_output_buffer_limit_compat(self) -> None:
        from unittest import mock

        real_decomp_cls = c9.brotli.Decompressor

        class _PositionalOnlyBrotliShim:
            def __init__(self) -> None:
                self._inner = real_decomp_cls()

            def process(self, data: bytes, output_buffer_limit: int, /) -> bytes:
                return self._inner.process(data, output_buffer_limit=output_buffer_limit)

            def can_accept_more_data(self) -> bool:
                return self._inner.can_accept_more_data()

            def is_finished(self) -> bool:
                return self._inner.is_finished()

        payload = b"hello world " * 500
        bomb = b"B" * (64 * 1024)
        with mock.patch.object(c9.brotli, "Decompressor", _PositionalOnlyBrotliShim):
            self.assertEqual(
                c9.safe_decompress_body(c9.brotli.compress(payload), "br"),
                (payload, True),
            )
            self.assertEqual(
                c9.safe_decompress_body(
                    c9.brotli.compress(bomb), "br", max_output_bytes=4096
                ),
                (b"", False),
            )


if __name__ == "__main__":
    unittest.main()
