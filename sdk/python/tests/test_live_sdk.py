"""Live E2E tests for `athena-py` (`sdk/python`) against a real compiled `athenad` binary."""

from __future__ import annotations

import os
import pathlib
import socket
import subprocess
import sys
import time
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SDK_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

from athena_sdk import (  # noqa: E402
    AthenaAuthError,
    AthenaClient,
    AthenaHttpError,
    sign_webhook_payload,
    verify_webhook_signature,
)


def _find_athenad_bin() -> pathlib.Path:
    override = os.environ.get("ATHENAD_BIN", "").strip()
    if override:
        p = pathlib.Path(override)
        if p.is_file():
            return p
        raise FileNotFoundError(f"ATHENAD_BIN does not exist: {p}")
    candidates = [
        REPO_ROOT / rel
        for rel in ("crates/target/release/athenad", "crates/target/debug/athenad")
        if (REPO_ROOT / rel).is_file()
    ]
    if candidates:
        return max(candidates, key=lambda p: p.stat().st_mtime)
    raise FileNotFoundError(
        "compiled athenad binary not found; build crates/athena-gateway or set ATHENAD_BIN"
    )


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestWebhookSignatureUnit(unittest.TestCase):
    def test_verify_webhook_signature_positive_and_negative_cases(self) -> None:
        secret = "athena-webhook-unit-secret-32-bytes!!"
        body = b'{"event":"crawl.completed","id":"job-1","completed":3}'
        now = 1_770_000_000
        hdr = sign_webhook_payload(secret, now - 12, body)

        self.assertTrue(
            verify_webhook_signature(secret, hdr, body, now_unix_s=now, max_skew_secs=300)
        )
        # Uppercase hex accepted via lowercase normalization
        self.assertTrue(
            verify_webhook_signature(
                secret, hdr.upper().replace("T=", "t=").replace("V1=", "v1="), body, now_unix_s=now
            )
        )
        # Wrong secret
        self.assertFalse(
            verify_webhook_signature(
                "wrong-webhook-secret-32-bytes!!!!", hdr, body, now_unix_s=now
            )
        )
        # Tampered body
        self.assertFalse(
            verify_webhook_signature(secret, hdr, body + b" ", now_unix_s=now)
        )
        # Expired beyond replay window
        self.assertFalse(
            verify_webhook_signature(
                secret, hdr, body, now_unix_s=now + 400, max_skew_secs=300
            )
        )
        # Future beyond skew
        future_hdr = sign_webhook_payload(secret, now + 600, body)
        self.assertFalse(
            verify_webhook_signature(
                secret, future_hdr, body, now_unix_s=now, max_skew_secs=300
            )
        )
        # Malformed headers & adversarial Unicode digits / NaN / bool / negative skew
        for bad in (
            "",
            "t=123",
            "v1=" + "a" * 64,
            "t=abc,v1=" + "a" * 64,
            "t=1,v1=short",
            "t=\u00b2,v1=" + "a" * 64,
            "t=\u0661\u0662,v1=" + "a" * 64,
        ):
            self.assertFalse(verify_webhook_signature(secret, bad, body, now_unix_s=now))
        self.assertFalse(verify_webhook_signature(secret, hdr, body, now_unix_s=float("nan")))
        self.assertFalse(verify_webhook_signature(secret, hdr, body, now_unix_s=float("inf")))
        self.assertFalse(verify_webhook_signature(secret, hdr, body, now_unix_s=now, max_skew_secs=-1))
        self.assertFalse(verify_webhook_signature(secret, hdr, body, now_unix_s=now, max_skew_secs=True))
        with self.assertRaises(ValueError):
            sign_webhook_payload(secret, -5, body)


class TestAthenaPythonSdkLive(unittest.TestCase):
    proc: subprocess.Popen[bytes]
    port: int
    base_url: str
    hmac_secret: str
    static_bearer: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.hmac_secret = "athena-py-sdk-live-hmac-secret-32b!!"
        cls.static_bearer = "athena-py-sdk-static-bearer-token-32!"
        cls.port = _free_loopback_port()
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        athenad = _find_athenad_bin()

        env = os.environ.copy()
        env["ATHENA_PY_SDK_SECRET"] = cls.hmac_secret
        env["ATHENA_PY_SDK_BEARER"] = cls.static_bearer

        cls.proc = subprocess.Popen(
            [
                str(athenad),
                "--bind",
                f"127.0.0.1:{cls.port}",
                "--allowed-host",
                f"127.0.0.1:{cls.port}",
                "--auth-secret-env",
                "ATHENA_PY_SDK_SECRET",
                "--bearer-token-env",
                "ATHENA_PY_SDK_BEARER",
                "--skills-root",
                str(REPO_ROOT),
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

        deadline = time.time() + 15.0
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", cls.port), timeout=0.5):
                    return
            except OSError:
                if cls.proc.poll() is not None:
                    stderr = cls.proc.stderr.read().decode("utf-8", errors="replace") if cls.proc.stderr else ""
                    raise RuntimeError(f"athenad exited early: {stderr}")
                time.sleep(0.05)
        raise TimeoutError(f"athenad failed to bind {cls.base_url}")

    @classmethod
    def tearDownClass(cls) -> None:
        if getattr(cls, "proc", None) is not None and cls.proc.poll() is None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                cls.proc.kill()
                cls.proc.wait(timeout=5.0)
        if getattr(cls, "proc", None) is not None and cls.proc.stderr is not None:
            cls.proc.stderr.close()

    def test_auth_modes_and_auth_error_paths(self) -> None:
        # 1. HMAC Bearer auth
        with AthenaClient(
            self.base_url, hmac_secret=self.hmac_secret, tenant_id="py-tenant-hmac"
        ) as client:
            h = client.health()
            self.assertTrue(h["success"])
            self.assertEqual(h["status"], "ok")

        # 2. Static Bearer auth
        with AthenaClient(self.base_url, bearer_token=self.static_bearer) as client:
            h = client.health()
            self.assertTrue(h["success"])

        # 3. Signed tenant header auth + case-insensitive default_headers override safety
        with AthenaClient(
            self.base_url,
            hmac_secret=self.hmac_secret,
            tenant_id="py-tenant-hdr",
            auth_mode="tenant_header",
        ) as client:
            h = client.health()
            self.assertTrue(h["success"])

        with AthenaClient(
            self.base_url,
            bearer_token=self.static_bearer,
            default_headers={"authorization": "Bearer stale-duplicate"},
        ) as client:
            h = client.health()
            self.assertTrue(h["success"])

        # 4. Missing credentials -> 401 AthenaAuthError (including /openapi.json since --public-discovery is off!)
        unauth = AthenaClient(self.base_url)
        with self.assertRaises(AthenaAuthError) as ctx1:
            unauth.health()
        self.assertEqual(ctx1.exception.status_code, 401)
        with self.assertRaises(AthenaAuthError) as ctx2:
            unauth.openapi()
        self.assertEqual(ctx2.exception.status_code, 401)

        # 5. Wrong HMAC secret -> 401 AthenaAuthError
        bad = AthenaClient(
            self.base_url,
            hmac_secret="definitely-wrong-secret-at-least-16b!",
            tenant_id="py-bad",
        )
        with self.assertRaises(AthenaAuthError) as ctx3:
            bad.health()
        self.assertEqual(ctx3.exception.status_code, 401)

    def test_discovery_endpoints_openapi_llms_auth_utcp(self) -> None:
        client = AthenaClient(
            self.base_url, hmac_secret=self.hmac_secret, tenant_id="py-discovery"
        )
        spec = client.openapi()
        self.assertEqual(spec["openapi"], "3.1.0")
        self.assertIn("/v2/crawl/{id}", spec["paths"])
        self.assertIn("/v2/extract", spec["paths"])
        self.assertIn("/v2/map", spec["paths"])
        self.assertIn("/v2/search", spec["paths"])
        self.assertIn("/mcp", spec["paths"])

        llms = client.llms_txt()
        self.assertIn("Athena Omega Gateway", llms)
        self.assertIn("/openapi.json", llms)

        auth_doc = client.auth_md()
        self.assertIn("X-Athena-Signature", auth_doc)

        utcp = client.utcp_manual()
        tool_names = {t["name"] for t in utcp["tools"]}
        self.assertTrue(
            {"athena_extract", "athena_scrape", "athena_map", "athena_crawl", "athena_search", "athena_health"}.issubset(
                tool_names
            )
        )

    def test_extract_html_binary_csv_and_json_schema(self) -> None:
        client = AthenaClient(
            self.base_url, hmac_secret=self.hmac_secret, tenant_id="py-extract"
        )
        # 1. HTML + JSON Schema deterministic extraction
        html = (
            '<!doctype html><html lang="en"><head>'
            "<title>Athena SDK Guide</title>"
            '<script type="application/ld+json">'
            '{"@type":"SoftwareApplication","name":"Athena Omega","version":"0.1.0"}'
            "</script>"
            "</head><body><main><h1>Athena Omega</h1>"
            "<p>Zero-dependency Python SDK verification document.</p></main></body></html>"
        )
        schema = {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "version": {"type": "string"},
            },
            "required": ["name"],
        }
        res = client.extract(
            html=html,
            base_url="https://docs.example.org/sdk",
            formats=["markdown", "toon"],
            schema=schema,
            extraction_mode="deterministic",
        )
        self.assertTrue(res["success"])
        data = res["data"]
        self.assertIn("Athena Omega", data["markdown"])
        self.assertTrue(data["schema_valid"])
        self.assertEqual(data["extracted"]["name"], "Athena Omega")

        # 2. Binary CSV bytes via content=b"..." -> automatic content_base64
        csv_bytes = b"metric,value,unit\nlatency_p50,0.34,ms\nrecall,100.0,pct\n"
        bin_res = client.extract(
            content=csv_bytes,
            content_type="text/csv",
            filename="metrics.csv",
            formats=["markdown", "toon"],
        )
        self.assertTrue(bin_res["success"])
        self.assertEqual(bin_res["data"]["metadata"].get("documentFormat"), "csv")
        self.assertIn("latency_p50", bin_res["data"]["markdown"])

    def test_scrape_map_crawl_search_and_job_error_paths(self) -> None:
        client = AthenaClient(
            self.base_url, hmac_secret=self.hmac_secret, tenant_id="py-routes"
        )
        # SSRF-blocked loopback target returns structured 403 AthenaAuthError
        with self.assertRaises(AthenaAuthError) as scrape_err:
            client.scrape("http://127.0.0.1:9/secret")
        self.assertEqual(scrape_err.exception.status_code, 403)

        with self.assertRaises(AthenaAuthError) as map_err:
            client.map("http://169.254.169.254/latest/meta-data/")
        self.assertEqual(map_err.exception.status_code, 403)

        with self.assertRaises(AthenaAuthError) as crawl_err:
            client.crawl("http://127.0.0.1:9/root", limit=3)
        self.assertEqual(crawl_err.exception.status_code, 403)

        with self.assertRaises(AthenaAuthError) as crawl_async_err:
            client.crawl_async("http://127.0.0.1:9/root", limit=3)
        self.assertEqual(crawl_async_err.exception.status_code, 403)

        # Unknown crawl job ID returns structured 404 AthenaHttpError
        with self.assertRaises(AthenaHttpError) as job_err:
            client.get_crawl_job("00000000-0000-4000-8000-000000000000")
        self.assertEqual(job_err.exception.status_code, 404)

        with self.assertRaises(AthenaHttpError) as cancel_err:
            client.cancel_crawl_job("00000000-0000-4000-8000-000000000000")
        self.assertEqual(cancel_err.exception.status_code, 404)

        # Unconfigured search provider returns clean 501 AthenaHttpError
        with self.assertRaises(AthenaHttpError) as search_err:
            client.search("athena omega")
        self.assertEqual(search_err.exception.status_code, 501)

    def test_wave6_b1_vietnamese_unicode_and_multitier_table(self) -> None:
        client = AthenaClient(
            self.base_url, hmac_secret=self.hmac_secret, tenant_id="py-b1-vi"
        )
        # Decomposed NFD Vietnamese ("phở", "điện toán") + multi-tier table
        html = (
            "<html><body><h1>Báo cáo điện toán đám mây</h1>"
            "<p>Món phở Hà Nội chuẩn vị: pho\u031b\u0309 và đie\u0323\u0302n toa\u0301n.</p>"
            "<table><thead>"
            "<tr><th rowspan='2'>Khu vực</th><th colspan='2'>Độ trễ</th></tr>"
            "<tr><th>p50</th><th>p95</th></tr>"
            "</thead><tbody>"
            "<tr><td>Hà Nội</td><td>12.5 ms</td><td>24.0 ms</td></tr>"
            "</tbody></table></body></html>"
        )
        schema = {
            "type": "object",
            "properties": {
                "Khu vực": {"type": "string"},
                "Độ trễ > p50": {"type": "string"},
            },
            "required": ["Khu vực"],
        }
        res = client.extract(
            html=html,
            base_url="https://docs.example.org/vi-b1",
            formats=["markdown", "toon"],
            schema=schema,
            extraction_mode="deterministic",
            only_main_content=False,
        )
        self.assertTrue(res["success"])
        data = res["data"]
        md = data["markdown"]
        self.assertIn("điện toán", md)
        self.assertIn("phở", md)
        self.assertIn("Hà Nội", md)
        self.assertIn("12.5 ms", md)
        self.assertTrue(data.get("schema_valid"), f"schema_valid false: {data.get('validation_errors')}")
        extracted = data.get("extracted") or {}
        self.assertEqual(extracted.get("Khu vực"), "Hà Nội")
        self.assertIn("12.5 ms", str(extracted.get("Độ trễ > p50", "")))
        toon = data.get("toon") or ""
        self.assertIn("phở", toon)
        self.assertIn("điện toán", toon)


if __name__ == "__main__":
    unittest.main()
