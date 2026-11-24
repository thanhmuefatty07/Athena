"""Comprehensive unit, cryptographic, concurrency & live local TLS loopback tests for Suite C9.1-C9.8."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import socket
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


if __name__ == "__main__":
    unittest.main()
