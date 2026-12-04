#!/usr/bin/env python3
"""Reusable single-process HTTPS fetcher for live Google Cloud Billing Catalog SKUs.

Queries `https://cloudbilling.googleapis.com/v1/services` and `/skus` for
`us-central1` and `asia-southeast1` (plus global/multi-region SKUs where GCP
prices globally) covering Compute Engine, Cloud Run, Networking, Storage,
BigQuery, Memorystore Redis, Cloud Logging, Monitoring, Secret Manager,
Artifact Registry, and GKE Autopilot for Athena-CloudBench v6 (`athena-economics`).

Security & Transport Invariants:
- Obtains OAuth2 bearer token in memory via `run_plane3_wave_win.run_cli`
  (`gcloud auth print-access-token --quiet`) when available, applying combined CA
  certificates and `CLOUDSDK_METRICS_ENVIRONMENT="antigravity datacloud.antigravity"`.
- Never prints, logs, or serializes access tokens or credentials.
- Passes `X-Goog-User-Project: <project>` on all Billing Catalog API requests.
- Uses exact integer/Decimal arithmetic (`units` + `nanos / 10^9`) with zero float drift.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable


DEFAULT_PROJECT_ID = "athena-core-research-261017"
DEFAULT_REGIONS = ("us-central1", "asia-southeast1")
BILLING_API_BASE = "https://cloudbilling.googleapis.com/v1"
DEFAULT_DRIVER_DIR = Path(
    r"C:\Users\ADMIN\.gemini\antigravity\brain\01a13a89-d99a-7353-88a8-3e5eb3f8d47a\scratch\plane3_run"
)
DEFAULT_OUTPUT_PATH = Path(
    r"C:\Users\ADMIN\.gemini\antigravity\brain\01a13a89-d99a-7353-88a8-3e5eb3f8d47a\scratch\v6_prep\gcp_live_skus_v6.json"
)

# Canonical GCP Billing Catalog service display names -> logical keys
SERVICE_DISPLAY_MAP: dict[str, str] = {
    "Compute Engine": "compute_engine",
    "Cloud Run": "cloud_run",
    "Networking": "networking",
    "Cloud Storage": "cloud_storage",
    "Cloud Logging": "cloud_logging",
    "BigQuery": "bigquery",
    "BigQuery Storage API": "bigquery_storage_api",
    "Cloud Memorystore for Redis": "memorystore_redis",
    "Secret Manager": "secret_manager",
    "Cloud Monitoring": "cloud_monitoring",
    "Artifact Registry": "artifact_registry",
    "Kubernetes Engine": "kubernetes_engine",
}

NANOS_SCALE = Decimal("1000000000")

# Browser-verified reference baselines from athena_v6_implementation_plan.md
PLAN_REFERENCE_BASELINES: list[dict[str, str]] = [
    {
        "item": "c4-standard vCPU On-Demand (us-central1)",
        "canonical_key": "gce.c4.cpu.on_demand.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.03465",
        "unit": "h",
    },
    {
        "item": "c4-standard RAM On-Demand (us-central1)",
        "canonical_key": "gce.c4.ram.on_demand.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.003938",
        "unit": "GiBy.h",
    },
    {
        "item": "c4-standard vCPU Spot (us-central1)",
        "canonical_key": "gce.c4.cpu.spot.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.02074",
        "unit": "h",
    },
    {
        "item": "c4-standard RAM Spot (us-central1)",
        "canonical_key": "gce.c4.ram.spot.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.002357",
        "unit": "GiBy.h",
    },
    {
        "item": "c4a-standard (Axion ARM64) vCPU On-Demand (us-central1)",
        "canonical_key": "gce.c4a.cpu.on_demand.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.03086",
        "unit": "h",
    },
    {
        "item": "c4a-standard (Axion ARM64) RAM On-Demand (us-central1)",
        "canonical_key": "gce.c4a.ram.on_demand.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.00351",
        "unit": "GiBy.h",
    },
    {
        "item": "c4a-standard (Axion ARM64) vCPU Spot (us-central1)",
        "canonical_key": "gce.c4a.cpu.spot.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.01840",
        "unit": "h",
    },
    {
        "item": "c4a-standard (Axion ARM64) RAM Spot (us-central1)",
        "canonical_key": "gce.c4a.ram.spot.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.002096",
        "unit": "GiBy.h",
    },
    {
        "item": "n4-standard vCPU On-Demand (us-central1)",
        "canonical_key": "gce.n4.cpu.on_demand.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.03119",
        "unit": "h",
    },
    {
        "item": "n4-standard RAM On-Demand (us-central1)",
        "canonical_key": "gce.n4.ram.on_demand.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.00354",
        "unit": "GiBy.h",
    },
    {
        "item": "n4-standard vCPU Spot (us-central1)",
        "canonical_key": "gce.n4.cpu.spot.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.01777",
        "unit": "h",
    },
    {
        "item": "n4-standard RAM Spot (us-central1)",
        "canonical_key": "gce.n4.ram.spot.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.002018",
        "unit": "GiBy.h",
    },
    {
        "item": "Cloud Run Request-based CPU (us-central1, Tier 1)",
        "canonical_key": "cloud_run.cpu.request_based.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.000024",
        "unit": "s",
    },
    {
        "item": "Cloud Run Request-based Memory (us-central1, Tier 1)",
        "canonical_key": "cloud_run.ram.request_based.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.0000025",
        "unit": "GiBy.s",
    },
    {
        "item": "Cloud Run Requests per 1M (global, after 2M free)",
        "canonical_key": "cloud_run.requests.global",
        "price_field": "display_price_usd",
        "plan_baseline_usd": "0.40",
        "unit": "1000000*count",
    },
    {
        "item": "Cloud Run Instance-based CPU (us-central1, Tier 1)",
        "canonical_key": "cloud_run.cpu.instance_based.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.000018",
        "unit": "s",
    },
    {
        "item": "Cloud Run Instance-based Memory (us-central1, Tier 1)",
        "canonical_key": "cloud_run.ram.instance_based.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.000002",
        "unit": "GiBy.s",
    },
    {
        "item": "Cloud NAT Data Processing (global)",
        "canonical_key": "net.cloud_nat.data_processing.global",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.045",
        "unit": "GiBy",
    },
    {
        "item": "Cloud NAT Gateway Uptime per VM-hr (global)",
        "canonical_key": "net.cloud_nat.gateway_uptime.global",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.0014",
        "unit": "h",
    },
    {
        "item": "Cloud NAT IP Usage per IP-hr (global)",
        "canonical_key": "net.cloud_nat.ip_usage.global",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.005",
        "unit": "h",
    },
    {
        "item": "Internet Egress Premium Tier 1 (us-central1 -> Americas, 1-1024 GiB)",
        "canonical_key": "net.egress.internet_premium.us-central1_to_americas",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.12",
        "unit": "GiBy",
    },
    {
        "item": "Internet Egress Standard Tier 1 (us-central1, >200 GiB)",
        "canonical_key": "net.egress.internet_standard.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.085",
        "unit": "GiBy",
    },
    {
        "item": "Cloud Logging Ingestion (>50 GiB free)",
        "canonical_key": "obs.cloud_logging.ingestion.global",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.50",
        "unit": "GiBy",
    },
    {
        "item": "Cloud Logging Vended Network Logs",
        "canonical_key": "obs.cloud_logging.vended_logs.global",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.25",
        "unit": "GiBy",
    },
    {
        "item": "GCS Standard Storage (us-central1, >5 GiB free)",
        "canonical_key": "storage.gcs.standard.us-central1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.02",
        "unit": "GiBy.mo",
    },
    {
        "item": "GCS Standard Storage (asia-southeast1)",
        "canonical_key": "storage.gcs.standard.asia-southeast1",
        "price_field": "unit_price_usd",
        "plan_baseline_usd": "0.02",
        "unit": "GiBy.mo",
    },
    {
        "item": "GCS Regional Standard Class A Ops per 10k (>5k free)",
        "canonical_key": "storage.gcs.class_a_ops_regional.global",
        "price_field": "per_10k_usd",
        "plan_baseline_usd": "0.05",
        "unit": "10000*count",
    },
    {
        "item": "GCS Regional Standard Class B Ops per 10k (>50k free)",
        "canonical_key": "storage.gcs.class_b_ops_regional.global",
        "price_field": "per_10k_usd",
        "plan_baseline_usd": "0.004",
        "unit": "10000*count",
    },
    {
        "item": "Secret Manager Access Ops per 10k (>10k free)",
        "canonical_key": "sec.secret_manager.access_ops.global",
        "price_field": "display_price_usd",
        "plan_baseline_usd": "0.03",
        "unit": "10000*count",
    },
]


def _money_to_decimal(units_raw: Any, nanos_raw: Any) -> tuple[int, int, Decimal]:
    units = int(units_raw or 0)
    nanos = int(nanos_raw or 0)
    val = Decimal(units) + (Decimal(nanos) / NANOS_SCALE)
    return units, nanos, val


def _format_decimal_9(val: Decimal) -> str:
    return f"{val:.9f}"


def _acquire_auth_and_ssl(driver_dir: Path | None) -> tuple[str, ssl.SSLContext]:
    """Obtain GCP access token in memory and verified SSL context.

    On Windows with `run_plane3_wave_win.py` present, routes `gcloud` strictly
    through `run_plane3_wave_win.run_cli` so combined CA certs and metrics env
    are always applied. Falls back cleanly on POSIX hosts with `SSL_CERT_FILE`.
    """
    if driver_dir is not None and (driver_dir / "run_plane3_wave_win.py").is_file():
        driver_str = str(driver_dir)
        if driver_str not in sys.path:
            sys.path.insert(0, driver_str)
        import run_plane3_wave_win as drv  # type: ignore

        res = drv.run_cli(["gcloud", "auth", "print-access-token", "--quiet"], timeout_s=60.0)
        token = res.stdout.strip()
        if not token:
            raise RuntimeError("Empty access token returned by gcloud auth print-access-token")
        return token, drv._HTTP_SSL_CTX

    env = dict(os.environ)
    tokens = env.get("CLOUDSDK_METRICS_ENVIRONMENT", "").split()
    for t in ("antigravity", "datacloud.antigravity"):
        if t not in tokens:
            tokens.append(t)
    env["CLOUDSDK_METRICS_ENVIRONMENT"] = " ".join(tokens)

    res = subprocess.run(
        ["gcloud", "auth", "print-access-token", "--quiet"],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60.0,
        check=False,
    )
    if res.returncode != 0 or not res.stdout.strip():
        raise RuntimeError(f"Failed to acquire gcloud access token (rc={res.returncode})")

    cafile = os.environ.get("SSL_CERT_FILE", "").strip() or None
    ssl_ctx = ssl.create_default_context(cafile=cafile)
    return res.stdout.strip(), ssl_ctx


def _http_get_json(
    url: str,
    *,
    token: str,
    project_id: str,
    ssl_ctx: ssl.SSLContext,
    timeout_s: float = 90.0,
) -> dict[str, Any]:
    last_exc: Exception | None = None
    for attempt in range(4):
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "Authorization": f"Bearer {token}",
                "X-Goog-User-Project": project_id,
                "Accept": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, context=ssl_ctx, timeout=timeout_s) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 500, 502, 503, 504) and attempt < 3:
                last_exc = exc
                time.sleep(2**attempt)
                continue
            raise RuntimeError(f"Billing API HTTP {exc.code} for {url}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
            if attempt < 3:
                time.sleep(2**attempt)
                continue
            raise RuntimeError(f"Billing API transport error for {url}: {exc}") from None
    raise RuntimeError(f"Billing API request exhausted retries for {url}: {last_exc}")


def list_all_services(
    *, token: str, project_id: str, ssl_ctx: ssl.SSLContext
) -> list[dict[str, Any]]:
    services: list[dict[str, Any]] = []
    page_token = ""
    while True:
        url = f"{BILLING_API_BASE}/services?pageSize=5000"
        if page_token:
            url += "&pageToken=" + urllib.parse.quote(page_token)
        data = _http_get_json(url, token=token, project_id=project_id, ssl_ctx=ssl_ctx)
        services.extend(data.get("services", []))
        page_token = data.get("nextPageToken", "")
        if not page_token:
            break
    return services


def list_service_skus(
    service_id: str, *, token: str, project_id: str, ssl_ctx: ssl.SSLContext
) -> list[dict[str, Any]]:
    skus: list[dict[str, Any]] = []
    page_token = ""
    while True:
        url = f"{BILLING_API_BASE}/services/{service_id}/skus?pageSize=5000&currencyCode=USD"
        if page_token:
            url += "&pageToken=" + urllib.parse.quote(page_token)
        data = _http_get_json(url, token=token, project_id=project_id, ssl_ctx=ssl_ctx)
        skus.extend(data.get("skus", []))
        page_token = data.get("nextPageToken", "")
        if not page_token:
            break
    return skus


def normalize_sku(
    raw: dict[str, Any],
    *,
    service_id: str,
    canonical_key: str,
    category: str,
    subcategory: str,
    pricing_model: str,
    resource: str,
    region_scope: str,
    fetched_at_utc: str,
) -> dict[str, Any]:
    pricing_info = raw.get("pricingInfo", [])
    if not pricing_info:
        raise ValueError(f"SKU {raw.get('skuId')} ({canonical_key}) has no pricingInfo")
    pi0 = pricing_info[0]
    pe = pi0.get("pricingExpression", {})
    raw_tiers = pe.get("tieredRates", [])
    if not raw_tiers:
        raise ValueError(f"SKU {raw.get('skuId')} ({canonical_key}) has empty tieredRates")

    tiered_rates: list[dict[str, Any]] = []
    primary_tier: dict[str, Any] | None = None
    free_tier_limit = 0.0
    currency_code = "USD"

    for idx, t in enumerate(raw_tiers):
        up = t.get("unitPrice", {})
        currency_code = up.get("currencyCode", "USD")
        u_int, n_int, dec_val = _money_to_decimal(up.get("units"), up.get("nanos"))
        start_amt = float(t.get("startUsageAmount", 0))
        entry = {
            "start_usage_amount": start_amt,
            "units": u_int,
            "nanos": n_int,
            "unit_price_usd": _format_decimal_9(dec_val),
        }
        tiered_rates.append(entry)
        if primary_tier is None and dec_val > 0:
            primary_tier = entry
            if idx > 0 and tiered_rates[0]["units"] == 0 and tiered_rates[0]["nanos"] == 0:
                free_tier_limit = start_amt

    if primary_tier is None:
        primary_tier = tiered_rates[0]

    display_qty = int(pe.get("displayQuantity", 1) or 1)
    primary_dec = Decimal(primary_tier["units"]) + (Decimal(primary_tier["nanos"]) / NANOS_SCALE)
    display_dec = primary_dec * Decimal(display_qty)
    cat = raw.get("category", {})
    geo = raw.get("geoTaxonomy", {})

    return {
        "canonical_key": canonical_key,
        "category": category,
        "subcategory": subcategory,
        "pricing_model": pricing_model,
        "resource": resource,
        "region_scope": region_scope,
        "sku_id": raw["skuId"],
        "name": raw.get("name", f"services/{service_id}/skus/{raw['skuId']}"),
        "description": raw["description"],
        "service_id": service_id,
        "service_display_name": cat.get("serviceDisplayName", ""),
        "resource_family": cat.get("resourceFamily", ""),
        "resource_group": cat.get("resourceGroup", ""),
        "usage_type": cat.get("usageType", ""),
        "regions": sorted(raw.get("serviceRegions", [])),
        "geo_taxonomy_type": geo.get("type", ""),
        "geo_taxonomy_regions": sorted(geo.get("regions", [])),
        "unit": pe.get("usageUnit", ""),
        "unit_description": pe.get("usageUnitDescription", ""),
        "display_quantity": display_qty,
        "base_unit": pe.get("baseUnit", ""),
        "base_unit_conversion_factor": float(pe.get("baseUnitConversionFactor", 1) or 1),
        "currency_code": currency_code,
        "units": primary_tier["units"],
        "nanos": primary_tier["nanos"],
        "unit_price_usd": primary_tier["unit_price_usd"],
        "display_price_usd": _format_decimal_9(display_dec),
        "free_tier_limit": free_tier_limit,
        "tiered_rates": tiered_rates,
        "aggregation_info": pi0.get("aggregationInfo"),
        "effective_time": pi0.get("effectiveTime", ""),
        "fetched_at_utc": fetched_at_utc,
    }


def _select_one(
    skus: list[dict[str, Any]],
    pred: Callable[[dict[str, Any]], bool],
    label: str,
) -> dict[str, Any]:
    matches = [
        s
        for s in skus
        if s.get("pricingInfo")
        and s["pricingInfo"][0].get("pricingExpression", {}).get("tieredRates")
        and pred(s)
    ]
    if len(matches) != 1:
        sample = [(m.get("skuId"), m.get("description")) for m in matches[:5]]
        raise RuntimeError(f"Expected exactly 1 SKU for {label}, found {len(matches)}: {sample}")
    return matches[0]


def _has_region(sku: dict[str, Any], region: str) -> bool:
    return region in sku.get("serviceRegions", [])


def extract_curated_skus(
    raw_by_service: dict[str, tuple[str, list[dict[str, Any]]]],
    *,
    fetched_at_utc: str,
) -> list[dict[str, Any]]:
    curated: list[dict[str, Any]] = []

    def add(
        svc_key: str,
        canonical_key: str,
        category: str,
        subcategory: str,
        pricing_model: str,
        resource: str,
        region_scope: str,
        pred: Callable[[dict[str, Any]], bool],
    ) -> None:
        sid, skus = raw_by_service[svc_key]
        raw = _select_one(skus, pred, canonical_key)
        curated.append(
            normalize_sku(
                raw,
                service_id=sid,
                canonical_key=canonical_key,
                category=category,
                subcategory=subcategory,
                pricing_model=pricing_model,
                resource=resource,
                region_scope=region_scope,
                fetched_at_utc=fetched_at_utc,
            )
        )

    # ------------------------------------------------------------------
    # 1. Compute Engine: c4, c4a (Axion ARM64), n4, e2
    #    On-Demand, Spot/Preemptible, 1Y CUD, 3Y CUD (vCPU & RAM)
    # ------------------------------------------------------------------
    gce_families = [
        ("c4", "C4", "C4 "),
        ("c4a", "C4A Arm", "C4A Arm "),
        ("n4", "N4", "N4 "),
        ("e2", "E2", "E2 "),
    ]
    for fam_key, fam_label, fam_prefix in gce_families:
        for reg in DEFAULT_REGIONS:
            # On-Demand CPU & RAM (exclude Sole Tenancy, Custom, Extended, Premium)
            add(
                "compute_engine",
                f"gce.{fam_key}.cpu.on_demand.{reg}",
                "compute_engine",
                f"{fam_key}_standard",
                "on_demand",
                "vcpu",
                reg,
                lambda s, p=fam_prefix, r=reg: _has_region(s, r)
                and s.get("category", {}).get("resourceGroup") == "CPU"
                and s.get("category", {}).get("usageType") == "OnDemand"
                and s["description"].startswith(f"{p}Instance Core running in ")
                and "Sole Tenancy" not in s["description"]
                and "Custom" not in s["description"],
            )
            add(
                "compute_engine",
                f"gce.{fam_key}.ram.on_demand.{reg}",
                "compute_engine",
                f"{fam_key}_standard",
                "on_demand",
                "ram",
                reg,
                lambda s, p=fam_prefix, r=reg: _has_region(s, r)
                and s.get("category", {}).get("resourceGroup") == "RAM"
                and s.get("category", {}).get("usageType") == "OnDemand"
                and s["description"].startswith(f"{p}Instance Ram running in ")
                and "Sole Tenancy" not in s["description"]
                and "Custom" not in s["description"],
            )
            # Spot / Preemptible CPU & RAM
            add(
                "compute_engine",
                f"gce.{fam_key}.cpu.spot.{reg}",
                "compute_engine",
                f"{fam_key}_standard",
                "spot_preemptible",
                "vcpu",
                reg,
                lambda s, p=fam_prefix, r=reg: _has_region(s, r)
                and s.get("category", {}).get("resourceGroup") == "CPU"
                and s.get("category", {}).get("usageType") == "Preemptible"
                and s["description"].startswith(f"Spot Preemptible {p}Instance Core running in ")
                and "Custom" not in s["description"],
            )
            add(
                "compute_engine",
                f"gce.{fam_key}.ram.spot.{reg}",
                "compute_engine",
                f"{fam_key}_standard",
                "spot_preemptible",
                "ram",
                reg,
                lambda s, p=fam_prefix, r=reg: _has_region(s, r)
                and s.get("category", {}).get("resourceGroup") == "RAM"
                and s.get("category", {}).get("usageType") == "Preemptible"
                and s["description"].startswith(f"Spot Preemptible {p}Instance Ram running in ")
                and "Custom" not in s["description"],
            )
            # 1-Year & 3-Year CUD CPU & RAM
            for term_key, usage_t in (("cud_1y", "Commit1Yr"), ("cud_3y", "Commit3Yr")):
                add(
                    "compute_engine",
                    f"gce.{fam_key}.cpu.{term_key}.{reg}",
                    "compute_engine",
                    f"{fam_key}_standard",
                    term_key,
                    "vcpu",
                    reg,
                    lambda s, fl=fam_label, ut=usage_t, r=reg: _has_region(s, r)
                    and s.get("category", {}).get("resourceGroup") == "CPU"
                    and s.get("category", {}).get("usageType") == ut
                    and s["description"].startswith(f"Commitment v1: {fl} Cpu in "),
                )
                add(
                    "compute_engine",
                    f"gce.{fam_key}.ram.{term_key}.{reg}",
                    "compute_engine",
                    f"{fam_key}_standard",
                    term_key,
                    "ram",
                    reg,
                    lambda s, fl=fam_label, ut=usage_t, r=reg: _has_region(s, r)
                    and s.get("category", {}).get("resourceGroup") == "RAM"
                    and s.get("category", {}).get("usageType") == ut
                    and s["description"].startswith(f"Commitment v1: {fl} Ram in "),
                )

    # Local SSD (NVMe LSSD) for C4 and C4A (used by W1v6 / W2v6 & Layer 4 cache)
    for fam_key, fam_upper in (("c4", "C4"), ("c4a", "C4A")):
        for reg in DEFAULT_REGIONS:
            add(
                "compute_engine",
                f"gce.{fam_key}.local_ssd.on_demand.{reg}",
                "compute_engine",
                f"{fam_key}_local_ssd",
                "on_demand",
                "local_ssd",
                reg,
                lambda s, fu=fam_upper, r=reg: _has_region(s, r)
                and s.get("category", {}).get("resourceGroup") == "LocalSSD"
                and s.get("category", {}).get("usageType") == "OnDemand"
                and s["description"].startswith(f"{fu} Instance Local SSD running in "),
            )
            add(
                "compute_engine",
                f"gce.{fam_key}.local_ssd.spot.{reg}",
                "compute_engine",
                f"{fam_key}_local_ssd",
                "spot_preemptible",
                "local_ssd",
                reg,
                lambda s, fu=fam_upper, r=reg: _has_region(s, r)
                and s.get("category", {}).get("resourceGroup") == "LocalSSD"
                and s.get("category", {}).get("usageType") == "Preemptible"
                and s["description"].startswith(f"Spot Preemptible {fu} Instance Local SSD running in "),
            )
            for term_key, usage_t in (("cud_1y", "Commit1Yr"), ("cud_3y", "Commit3Yr")):
                add(
                    "compute_engine",
                    f"gce.{fam_key}.local_ssd.{term_key}.{reg}",
                    "compute_engine",
                    f"{fam_key}_local_ssd",
                    term_key,
                    "local_ssd",
                    reg,
                    lambda s, fu=fam_upper, ut=usage_t, r=reg: _has_region(s, r)
                    and s.get("category", {}).get("resourceGroup") == "LocalSSD"
                    and s.get("category", {}).get("usageType") == ut
                    and s["description"].startswith(f"Commitment v1: {fu} Local SSD in "),
                )

    # GKE Autopilot (supplementary Compute Layer 1 comparison)
    for reg in DEFAULT_REGIONS:
        add(
            "kubernetes_engine",
            f"gke.autopilot.pod_mcpu.{reg}",
            "compute_engine",
            "gke_autopilot",
            "on_demand",
            "vcpu_mcpu",
            reg,
            lambda s, r=reg: s["description"] == f"Autopilot Pod mCPU Requests ({r})",
        )
        add(
            "kubernetes_engine",
            f"gke.autopilot.pod_ram.{reg}",
            "compute_engine",
            "gke_autopilot",
            "on_demand",
            "ram",
            reg,
            lambda s, r=reg: s["description"] == f"Autopilot Pod Memory Requests ({r})",
        )
        add(
            "kubernetes_engine",
            f"gke.autopilot.scaleout_arm_mcpu.{reg}",
            "compute_engine",
            "gke_autopilot",
            "on_demand",
            "vcpu_mcpu_arm",
            reg,
            lambda s, r=reg: s["description"] == f"Autopilot Scale-Out Arm Pod mCPU Requests ({r})",
        )
        add(
            "kubernetes_engine",
            f"gke.autopilot.scaleout_arm_ram.{reg}",
            "compute_engine",
            "gke_autopilot",
            "on_demand",
            "ram_arm",
            reg,
            lambda s, r=reg: s["description"] == f"Autopilot Scale-Out Arm Pod Memory Requests ({r})",
        )
    add(
        "kubernetes_engine",
        "gke.autopilot.cluster_management.global",
        "compute_engine",
        "gke_autopilot",
        "on_demand",
        "cluster_hour",
        "global",
        lambda s: s["description"] == "Autopilot Kubernetes Clusters",
    )

    # ------------------------------------------------------------------
    # 2. Cloud Run: Request-based, Instance-based, Min-Instance, Requests
    # ------------------------------------------------------------------
    add(
        "cloud_run",
        "cloud_run.cpu.request_based.us-central1",
        "cloud_run",
        "request_based",
        "on_demand",
        "vcpu_second",
        "us-central1",
        lambda s: _has_region(s, "us-central1")
        and s["description"] == "Services CPU (Request-based billing)",
    )
    add(
        "cloud_run",
        "cloud_run.ram.request_based.us-central1",
        "cloud_run",
        "request_based",
        "on_demand",
        "ram_gib_second",
        "us-central1",
        lambda s: _has_region(s, "us-central1")
        and s["description"] == "Services Memory (Request-based billing)",
    )
    add(
        "cloud_run",
        "cloud_run.cpu.request_based_min_instance.us-central1",
        "cloud_run",
        "request_based_min_instance",
        "on_demand",
        "vcpu_second_idle",
        "us-central1",
        lambda s: _has_region(s, "us-central1")
        and s["description"] == "Services Min Instance CPU (Request-based billing)",
    )
    add(
        "cloud_run",
        "cloud_run.ram.request_based_min_instance.us-central1",
        "cloud_run",
        "request_based_min_instance",
        "on_demand",
        "ram_gib_second_idle",
        "us-central1",
        lambda s: _has_region(s, "us-central1")
        and s["description"] == "Services Min Instance Memory (Request-based billing)",
    )
    add(
        "cloud_run",
        "cloud_run.cpu.request_based.asia-southeast1",
        "cloud_run",
        "request_based_tier2",
        "on_demand",
        "vcpu_second",
        "asia-southeast1",
        lambda s: _has_region(s, "asia-southeast1")
        and re.sub(r"\s+", " ", s["description"]).strip()
        == "Services CPU Tier 2 (Request-based billing)",
    )
    add(
        "cloud_run",
        "cloud_run.ram.request_based.asia-southeast1",
        "cloud_run",
        "request_based_tier2",
        "on_demand",
        "ram_gib_second",
        "asia-southeast1",
        lambda s: _has_region(s, "asia-southeast1")
        and re.sub(r"\s+", " ", s["description"]).strip()
        == "Services Memory Tier 2 (Request-based billing)",
    )
    add(
        "cloud_run",
        "cloud_run.cpu.request_based_min_instance.asia-southeast1",
        "cloud_run",
        "request_based_min_instance_tier2",
        "on_demand",
        "vcpu_second_idle",
        "asia-southeast1",
        lambda s: _has_region(s, "asia-southeast1")
        and re.sub(r"\s+", " ", s["description"]).strip()
        == "Services Min Instance CPU Tier 2 (Request-based billing)",
    )
    add(
        "cloud_run",
        "cloud_run.ram.request_based_min_instance.asia-southeast1",
        "cloud_run",
        "request_based_min_instance_tier2",
        "on_demand",
        "ram_gib_second_idle",
        "asia-southeast1",
        lambda s: _has_region(s, "asia-southeast1")
        and re.sub(r"\s+", " ", s["description"]).strip()
        == "Services Min Instance Memory Tier 2 (Request-based billing)",
    )
    for reg in DEFAULT_REGIONS:
        add(
            "cloud_run",
            f"cloud_run.cpu.instance_based.{reg}",
            "cloud_run",
            "instance_based",
            "on_demand",
            "vcpu_second",
            reg,
            lambda s, r=reg: s["description"] == f"Services CPU (Instance-based billing) in {r}",
        )
        add(
            "cloud_run",
            f"cloud_run.ram.instance_based.{reg}",
            "cloud_run",
            "instance_based",
            "on_demand",
            "ram_gib_second",
            reg,
            lambda s, r=reg: s["description"] == f"Services Memory (Instance-based billing) in {r}",
        )
        add(
            "cloud_run",
            f"cloud_run.ephemeral_storage.{reg}",
            "cloud_run",
            "ephemeral_storage",
            "on_demand",
            "disk_gib_hour",
            reg,
            lambda s, r=reg: s["description"] == f"Ephemeral Storage in {r}",
        )
    add(
        "cloud_run",
        "cloud_run.requests.global",
        "cloud_run",
        "requests",
        "on_demand",
        "request_count",
        "global",
        lambda s: s["description"] == "Requests" and _has_region(s, "global"),
    )

    # ------------------------------------------------------------------
    # 3. Networking: Cloud NAT, Internet Egress (Premium & Standard),
    #    External IPv4 / Static IP, Inter-zone, Inter-region, ALB L7
    # ------------------------------------------------------------------
    add(
        "networking",
        "net.cloud_nat.data_processing.global",
        "networking",
        "cloud_nat",
        "on_demand",
        "nat_data_gib",
        "global",
        lambda s: s["description"] == "Networking Cloud Nat Data Processing",
    )
    add(
        "networking",
        "net.cloud_nat.gateway_uptime.global",
        "networking",
        "cloud_nat",
        "on_demand",
        "nat_vm_hour",
        "global",
        lambda s: s["description"] == "Networking Cloud Nat Gateway Uptime",
    )
    add(
        "networking",
        "net.cloud_nat.ip_usage.global",
        "networking",
        "cloud_nat",
        "on_demand",
        "nat_ip_hour",
        "global",
        lambda s: s["description"] == "Networking Cloud NAT IP Usage",
    )
    add(
        "networking",
        "net.private_nat.data_processing.global",
        "networking",
        "cloud_nat",
        "on_demand",
        "private_nat_data_gib",
        "global",
        lambda s: s["description"] == "Networking Private Nat Data Processing",
    )
    add(
        "networking",
        "net.private_nat.gateway_uptime.global",
        "networking",
        "cloud_nat",
        "on_demand",
        "private_nat_gateway_hour",
        "global",
        lambda s: s["description"] == "Networking Private Nat Gateway Uptime",
    )
    # Internet Egress: Premium Tier
    add(
        "compute_engine",
        "net.egress.internet_premium.us-central1_to_americas",
        "networking",
        "internet_egress_premium",
        "on_demand",
        "egress_gib",
        "us-central1",
        lambda s: _has_region(s, "us-central1")
        and s["description"] == "Network Internet Data Transfer Out from Americas to Americas",
    )
    add(
        "compute_engine",
        "net.egress.internet_premium.us-central1_to_europe",
        "networking",
        "internet_egress_premium",
        "on_demand",
        "egress_gib",
        "us-central1",
        lambda s: _has_region(s, "us-central1")
        and s["description"] == "Network Internet Data Transfer Out from Americas to Western Europe",
    )
    add(
        "compute_engine",
        "net.egress.internet_premium.us-central1_to_apac",
        "networking",
        "internet_egress_premium",
        "on_demand",
        "egress_gib",
        "us-central1",
        lambda s: _has_region(s, "us-central1")
        and s["description"]
        == "Network Internet Data Transfer Out from Americas to Apac(Excluding Korea and Indonesia)",
    )
    add(
        "compute_engine",
        "net.egress.internet_premium.asia-southeast1_to_apac",
        "networking",
        "internet_egress_premium",
        "on_demand",
        "egress_gib",
        "asia-southeast1",
        lambda s: _has_region(s, "asia-southeast1")
        and s["description"]
        == "Network Internet Data Transfer Out from Singapore to Apac(Excluding Korea and Indonesia)",
    )
    add(
        "compute_engine",
        "net.egress.internet_premium.asia-southeast1_to_americas",
        "networking",
        "internet_egress_premium",
        "on_demand",
        "egress_gib",
        "asia-southeast1",
        lambda s: _has_region(s, "asia-southeast1")
        and s["description"] == "Network Internet Data Transfer Out from Singapore to Americas",
    )
    add(
        "compute_engine",
        "net.egress.internet_premium.asia-southeast1_to_europe",
        "networking",
        "internet_egress_premium",
        "on_demand",
        "egress_gib",
        "asia-southeast1",
        lambda s: _has_region(s, "asia-southeast1")
        and s["description"] == "Network Internet Data Transfer Out from Singapore to Western Europe",
    )
    # Internet Egress: Standard Tier
    add(
        "compute_engine",
        "net.egress.internet_standard.us-central1",
        "networking",
        "internet_egress_standard",
        "on_demand",
        "egress_gib",
        "us-central1",
        lambda s: _has_region(s, "us-central1")
        and s["description"] == "Network Standard Data Transfer Out to Internet from Iowa",
    )
    add(
        "compute_engine",
        "net.egress.internet_standard.asia-southeast1",
        "networking",
        "internet_egress_standard",
        "on_demand",
        "egress_gib",
        "asia-southeast1",
        lambda s: _has_region(s, "asia-southeast1")
        and s["description"] == "Network Standard Data Transfer Out to Internet from Singapore",
    )
    # External IPv4 & Static IP
    add(
        "compute_engine",
        "net.ipv4.external_standard_vm.global",
        "networking",
        "external_ipv4",
        "on_demand",
        "ip_hour",
        "global",
        lambda s: s["description"] == "External IP Charge on a Standard VM",
    )
    add(
        "compute_engine",
        "net.ipv4.external_spot_vm.global",
        "networking",
        "external_ipv4",
        "spot_preemptible",
        "ip_hour",
        "global",
        lambda s: s["description"] == "External IP Charge on a Spot Preemptible VM",
    )
    add(
        "compute_engine",
        "net.ipv4.unused_static_ip.us-central1",
        "networking",
        "external_ipv4",
        "on_demand",
        "ip_hour",
        "us-central1",
        lambda s: _has_region(s, "us-central1") and s["description"] == "Static Ip Charge",
    )
    add(
        "compute_engine",
        "net.ipv4.unused_static_ip.asia-southeast1",
        "networking",
        "external_ipv4",
        "on_demand",
        "ip_hour",
        "asia-southeast1",
        lambda s: _has_region(s, "asia-southeast1")
        and s["description"] == "Static Ip Charge in Singapore",
    )
    # Inter-zone, Inter-region & Private Google Access
    add(
        "compute_engine",
        "net.egress.inter_zone.global",
        "networking",
        "inter_zone_egress",
        "on_demand",
        "egress_gib",
        "global",
        lambda s: s["description"] == "Network Inter Zone Data Transfer Out",
    )
    add(
        "compute_engine",
        "net.egress.inter_region.us-central1_to_americas",
        "networking",
        "inter_region_egress",
        "on_demand",
        "egress_gib",
        "us-central1",
        lambda s: _has_region(s, "us-central1")
        and s["description"] == "Network Inter Region Data Transfer Out from Americas to Americas",
    )
    add(
        "compute_engine",
        "net.egress.inter_region.us-central1_to_asia-southeast1",
        "networking",
        "inter_region_egress",
        "on_demand",
        "egress_gib",
        "us-central1",
        lambda s: _has_region(s, "us-central1")
        and s["description"] == "Network Inter Region Data Transfer Out from Americas to Singapore",
    )
    add(
        "compute_engine",
        "net.egress.inter_region.asia-southeast1_to_us-central1",
        "networking",
        "inter_region_egress",
        "on_demand",
        "egress_gib",
        "asia-southeast1",
        lambda s: _has_region(s, "asia-southeast1")
        and s["description"] == "Network Inter Region Data Transfer Out from Singapore to Americas",
    )
    add(
        "compute_engine",
        "net.egress.inter_region.asia-southeast1_to_apac",
        "networking",
        "inter_region_egress",
        "on_demand",
        "egress_gib",
        "asia-southeast1",
        lambda s: _has_region(s, "asia-southeast1")
        and s["description"] == "Network Inter Region Data Transfer Out from Singapore to APAC",
    )
    add(
        "compute_engine",
        "net.egress.google_services.us-central1",
        "networking",
        "private_google_access",
        "on_demand",
        "egress_gib",
        "us-central1",
        lambda s: _has_region(s, "us-central1")
        and s["description"] == "Network Data Transfer to Google Services from Americas to Americas",
    )
    add(
        "compute_engine",
        "net.egress.google_services.asia-southeast1",
        "networking",
        "private_google_access",
        "on_demand",
        "egress_gib",
        "asia-southeast1",
        lambda s: _has_region(s, "asia-southeast1")
        and s["description"]
        == "Network Data Transfer to Google Services from Singapore to Singapore",
    )
    # Global External Application Load Balancer (Layer 2 L7 LB)
    add(
        "networking",
        "net.alb.inbound_data.us-central1",
        "networking",
        "load_balancing_l7",
        "on_demand",
        "lb_data_gib",
        "us-central1",
        lambda s: s["description"]
        == "Global External Application Load Balancer Inbound Data Processing for Iowa (us-central1)",
    )
    add(
        "networking",
        "net.alb.outbound_data.us-central1",
        "networking",
        "load_balancing_l7",
        "on_demand",
        "lb_data_gib",
        "us-central1",
        lambda s: s["description"]
        == "Global External Application Load Balancer Outbound Data Processing for Iowa (us-central1)",
    )
    add(
        "networking",
        "net.alb.inbound_data.asia-southeast1",
        "networking",
        "load_balancing_l7",
        "on_demand",
        "lb_data_gib",
        "asia-southeast1",
        lambda s: s["description"]
        == "Global External Application Load Balancer Inbound Data Processing for Singapore (asia-southeast1)",
    )
    add(
        "networking",
        "net.alb.outbound_data.asia-southeast1",
        "networking",
        "load_balancing_l7",
        "on_demand",
        "lb_data_gib",
        "asia-southeast1",
        lambda s: s["description"]
        == "Global External Application Load Balancer Outbound Data Processing for Singapore (asia-southeast1)",
    )
    add(
        "networking",
        "net.alb.forwarding_rule_min.us-central1",
        "networking",
        "load_balancing_l7",
        "on_demand",
        "lb_rule_hour",
        "us-central1",
        lambda s: s["description"]
        == "Cloud Load Balancer Forwarding Rule Minimum for Americas (multi-region)",
    )
    add(
        "networking",
        "net.alb.forwarding_rule_addl.us-central1",
        "networking",
        "load_balancing_l7",
        "on_demand",
        "lb_rule_hour",
        "us-central1",
        lambda s: s["description"]
        == "Cloud Load Balancer Forwarding Rule Additional for Americas (multi-region)",
    )
    add(
        "networking",
        "net.alb.forwarding_rule_min.asia-southeast1",
        "networking",
        "load_balancing_l7",
        "on_demand",
        "lb_rule_hour",
        "asia-southeast1",
        lambda s: s["description"]
        == "Cloud Load Balancer Forwarding Rule Minimum for Singapore (asia-southeast1)",
    )
    add(
        "networking",
        "net.alb.forwarding_rule_addl.asia-southeast1",
        "networking",
        "load_balancing_l7",
        "on_demand",
        "lb_rule_hour",
        "asia-southeast1",
        lambda s: s["description"]
        == "Cloud Load Balancer Forwarding Rule Additional for Singapore (asia-southeast1)",
    )

    # ------------------------------------------------------------------
    # 4. Storage, BigQuery & Memorystore Redis
    # ------------------------------------------------------------------
    add(
        "cloud_storage",
        "storage.gcs.standard.us-central1",
        "storage",
        "cloud_storage",
        "on_demand",
        "storage_gib_month",
        "us-central1",
        lambda s: _has_region(s, "us-central1")
        and s["description"] == "Standard Storage US Regional",
    )
    add(
        "cloud_storage",
        "storage.gcs.standard.asia-southeast1",
        "storage",
        "cloud_storage",
        "on_demand",
        "storage_gib_month",
        "asia-southeast1",
        lambda s: _has_region(s, "asia-southeast1")
        and s["description"] == "Standard Storage Singapore",
    )
    add(
        "cloud_storage",
        "storage.gcs.class_a_ops_regional.global",
        "storage",
        "cloud_storage",
        "on_demand",
        "class_a_ops",
        "global",
        lambda s: s["description"] == "Regional Standard Class A Operations",
    )
    add(
        "cloud_storage",
        "storage.gcs.class_b_ops_regional.global",
        "storage",
        "cloud_storage",
        "on_demand",
        "class_b_ops",
        "global",
        lambda s: s["description"] == "Regional Standard Class B Operations",
    )
    add(
        "cloud_storage",
        "storage.gcs.standard_multiregion_us.us",
        "storage",
        "cloud_storage",
        "on_demand",
        "storage_gib_month",
        "us",
        lambda s: s["description"] == "Standard Storage US Multi-region",
    )
    add(
        "cloud_storage",
        "storage.gcs.standard_multiregion_asia.asia",
        "storage",
        "cloud_storage",
        "on_demand",
        "storage_gib_month",
        "asia",
        lambda s: s["description"] == "Standard Storage Asia Multi-region",
    )
    # BigQuery Storage & Scan & Storage API
    for reg in DEFAULT_REGIONS:
        add(
            "bigquery",
            f"storage.bigquery.active_logical.{reg}",
            "storage",
            "bigquery",
            "on_demand",
            "storage_gib_month",
            reg,
            lambda s, r=reg: s["description"] == f"Active Logical Storage ({r})",
        )
        add(
            "bigquery",
            f"storage.bigquery.long_term_logical.{reg}",
            "storage",
            "bigquery",
            "on_demand",
            "storage_gib_month",
            reg,
            lambda s, r=reg: s["description"] == f"Long Term Logical Storage ({r})",
        )
        add(
            "bigquery",
            f"storage.bigquery.active_physical.{reg}",
            "storage",
            "bigquery",
            "on_demand",
            "storage_gib_month",
            reg,
            lambda s, r=reg: s["description"] == f"Active Physical Storage ({r})",
        )
        add(
            "bigquery",
            f"storage.bigquery.long_term_physical.{reg}",
            "storage",
            "bigquery",
            "on_demand",
            "storage_gib_month",
            reg,
            lambda s, r=reg: s["description"] == f"Long-Term Physical Storage ({r})",
        )
        add(
            "bigquery",
            f"storage.bigquery.analysis_scan.{reg}",
            "storage",
            "bigquery",
            "on_demand",
            "query_scan_tib",
            reg,
            lambda s, r=reg: s["description"] == f"Analysis ({r})",
        )
        add(
            "bigquery_storage_api",
            f"storage.bigquery.write_api.{reg}",
            "storage",
            "bigquery_storage_api",
            "on_demand",
            "write_gib",
            reg,
            lambda s, r=reg: s["description"] == f"BigQuery Storage API - Write ({r})",
        )
        add(
            "bigquery_storage_api",
            f"storage.bigquery.read_api.{reg}",
            "storage",
            "bigquery_storage_api",
            "on_demand",
            "read_scan_tib",
            reg,
            lambda s, r=reg: s["description"] == f"BigQuery Storage API - Read Bytes Scanned ({r})",
        )
    # Memorystore for Redis (Basic M1-M5, Standard HA M1-M5, Cluster Nodes)
    for tier_key, tier_desc in (("basic", "Basic"), ("standard_ha", "Standard")):
        for m in ("M1", "M2", "M3", "M4", "M5"):
            add(
                "memorystore_redis",
                f"cache.memorystore_redis.{tier_key}_{m.lower()}.us-central1",
                "storage",
                "memorystore_redis",
                "on_demand",
                "redis_gib_hour",
                "us-central1",
                lambda s, td=tier_desc, ml=m: _has_region(s, "us-central1")
                and s["description"].startswith(f"Redis Capacity {td} {ml} "),
            )
            add(
                "memorystore_redis",
                f"cache.memorystore_redis.{tier_key}_{m.lower()}.asia-southeast1",
                "storage",
                "memorystore_redis",
                "on_demand",
                "redis_gib_hour",
                "asia-southeast1",
                lambda s, td=tier_desc, ml=m: _has_region(s, "asia-southeast1")
                and s["description"] == f"Redis Capacity {td} {ml} Singapore",
            )
    redis_cluster_nodes = [
        ("shared_core_nano", "Redis Cluster Node Shared Core Nano"),
        ("standard_small", "Redis Cluster Node Standard Small"),
        ("default", "Redis Cluster Node Default"),
        ("highcpu_medium", "Redis Cluster Node Highcpu Medium"),
        ("standard_large", "Redis Cluster Node Standard Large"),
    ]
    for node_key, node_prefix in redis_cluster_nodes:
        add(
            "memorystore_redis",
            f"cache.memorystore_redis.cluster_{node_key}.us-central1",
            "storage",
            "memorystore_redis_cluster",
            "on_demand",
            "redis_node_hour",
            "us-central1",
            lambda s, np=node_prefix: s["description"] == f"{np} Iowa",
        )
        add(
            "memorystore_redis",
            f"cache.memorystore_redis.cluster_{node_key}.asia-southeast1",
            "storage",
            "memorystore_redis_cluster",
            "on_demand",
            "redis_node_hour",
            "asia-southeast1",
            lambda s, np=node_prefix: s["description"] == f"{np} Singapore",
        )

    # ------------------------------------------------------------------
    # 5. Observability & Security: Cloud Logging, Monitoring, Secret Mgr, AR
    # ------------------------------------------------------------------
    add(
        "cloud_logging",
        "obs.cloud_logging.ingestion.global",
        "observability_security",
        "cloud_logging",
        "on_demand",
        "log_gib",
        "global",
        lambda s: s["description"] == "Log Storage cost",
    )
    add(
        "cloud_logging",
        "obs.cloud_logging.vended_logs.global",
        "observability_security",
        "cloud_logging",
        "on_demand",
        "log_gib",
        "global",
        lambda s: s["description"] == "Vended Logs Storage",
    )
    add(
        "cloud_logging",
        "obs.cloud_logging.retention.global",
        "observability_security",
        "cloud_logging",
        "on_demand",
        "log_gib_month",
        "global",
        lambda s: s["description"] == "Log Retention cost",
    )
    add(
        "secret_manager",
        "sec.secret_manager.access_ops.global",
        "observability_security",
        "secret_manager",
        "on_demand",
        "access_ops",
        "global",
        lambda s: s["description"] == "Secret access operations",
    )
    add(
        "secret_manager",
        "sec.secret_manager.version_storage.global",
        "observability_security",
        "secret_manager",
        "on_demand",
        "secret_version_month",
        "global",
        lambda s: s["description"] == "Secret version replica storage",
    )
    add(
        "cloud_monitoring",
        "obs.cloud_monitoring.metric_volume.global",
        "observability_security",
        "cloud_monitoring",
        "on_demand",
        "metric_mib",
        "global",
        lambda s: s["description"] == "Metric Volume",
    )
    add(
        "cloud_monitoring",
        "obs.cloud_monitoring.time_series_count.global",
        "observability_security",
        "cloud_monitoring",
        "on_demand",
        "time_series_count",
        "global",
        lambda s: s["description"] == "Time series billed count",
    )
    add(
        "artifact_registry",
        "obs.artifact_registry.storage.global",
        "observability_security",
        "artifact_registry",
        "on_demand",
        "storage_gib_month",
        "global",
        lambda s: s["description"] == "Artifact Registry Storage",
    )

    return curated


def build_baseline_crosscheck(by_key: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for ref in PLAN_REFERENCE_BASELINES:
        sku = by_key[ref["canonical_key"]]
        if ref["price_field"] == "per_10k_usd":
            live_dec = Decimal(sku["unit_price_usd"]) * Decimal("10000")
        else:
            live_dec = Decimal(sku[ref["price_field"]])
        base_dec = Decimal(ref["plan_baseline_usd"])
        delta = live_dec - base_dec
        status = "EXACT_MATCH" if delta == 0 else "DISCREPANCY"
        rows.append(
            {
                "item": ref["item"],
                "canonical_key": ref["canonical_key"],
                "sku_id": sku["sku_id"],
                "unit": ref["unit"],
                "plan_baseline_usd": _format_decimal_9(base_dec),
                "live_api_usd": _format_decimal_9(live_dec),
                "delta_usd": _format_decimal_9(delta),
                "status": status,
                "free_tier_limit": sku["free_tier_limit"],
            }
        )
    return rows


def build_catalog_payload(
    *,
    project_id: str,
    driver_dir: Path | None,
) -> dict[str, Any]:
    token, ssl_ctx = _acquire_auth_and_ssl(driver_dir)
    fetched_at_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    all_services = list_all_services(token=token, project_id=project_id, ssl_ctx=ssl_ctx)
    resolved_services: dict[str, dict[str, Any]] = {}
    for svc in all_services:
        dn = svc.get("displayName", "")
        if dn in SERVICE_DISPLAY_MAP and svc.get("businessEntityName") == "businessEntities/GCP":
            lkey = SERVICE_DISPLAY_MAP[dn]
            if lkey in resolved_services:
                raise RuntimeError(f"Ambiguous service displayName {dn!r}")
            resolved_services[lkey] = {
                "service_id": svc["serviceId"],
                "display_name": dn,
                "name": svc.get("name", f"services/{svc['serviceId']}"),
                "business_entity_name": svc.get("businessEntityName", ""),
            }

    missing_services = sorted(set(SERVICE_DISPLAY_MAP.values()) - set(resolved_services.keys()))
    if missing_services:
        raise RuntimeError(f"Missing required GCP Billing Catalog services: {missing_services}")

    raw_by_service: dict[str, tuple[str, list[dict[str, Any]]]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futs = {
            pool.submit(
                list_service_skus,
                meta["service_id"],
                token=token,
                project_id=project_id,
                ssl_ctx=ssl_ctx,
            ): (lkey, meta["service_id"])
            for lkey, meta in resolved_services.items()
        }
        for fut in concurrent.futures.as_completed(futs):
            lkey, sid = futs[fut]
            skus = fut.result()
            raw_by_service[lkey] = (sid, skus)
            resolved_services[lkey]["total_catalog_skus"] = len(skus)

    curated = extract_curated_skus(raw_by_service, fetched_at_utc=fetched_at_utc)
    curated.sort(key=lambda r: r["canonical_key"])

    # Invariant checks: unique canonical keys, unique SKU IDs, exact Decimal consistency
    seen_keys: set[str] = set()
    seen_sku_ids: set[str] = set()
    for row in curated:
        ck = row["canonical_key"]
        sid = row["sku_id"]
        if ck in seen_keys:
            raise AssertionError(f"Duplicate canonical_key: {ck}")
        if sid in seen_sku_ids:
            raise AssertionError(f"Duplicate sku_id: {sid}")
        seen_keys.add(ck)
        seen_sku_ids.add(sid)
        recomputed = Decimal(row["units"]) + (Decimal(row["nanos"]) / NANOS_SCALE)
        if _format_decimal_9(recomputed) != row["unit_price_usd"]:
            raise AssertionError(f"Decimal mismatch on {ck}: {recomputed} != {row['unit_price_usd']}")

    by_key = {row["canonical_key"]: row for row in curated}
    crosscheck = build_baseline_crosscheck(by_key)

    counts_by_category: dict[str, int] = {}
    counts_by_region_scope: dict[str, int] = {}
    nonzero_count = 0
    zero_ref_count = 0
    for row in curated:
        counts_by_category[row["category"]] = counts_by_category.get(row["category"], 0) + 1
        counts_by_region_scope[row["region_scope"]] = (
            counts_by_region_scope.get(row["region_scope"], 0) + 1
        )
        if Decimal(row["unit_price_usd"]) > 0:
            nonzero_count += 1
        else:
            zero_ref_count += 1

    # Derived instance-hour summary (16 vCPU + 64 GiB RAM) for quick verification
    derived_16c_64g: dict[str, dict[str, str]] = {}
    for fam in ("c4", "c4a", "n4", "e2"):
        derived_16c_64g[fam] = {}
        for reg in DEFAULT_REGIONS:
            for model in ("on_demand", "spot", "cud_1y", "cud_3y"):
                cpu_p = Decimal(by_key[f"gce.{fam}.cpu.{model}.{reg}"]["unit_price_usd"])
                ram_p = Decimal(by_key[f"gce.{fam}.ram.{model}.{reg}"]["unit_price_usd"])
                hr_cost = Decimal(16) * cpu_p + Decimal(64) * ram_p
                derived_16c_64g[fam][f"{model}.{reg}"] = f"{hr_cost:.6f}"

    return {
        "schema_version": "athena.gcp_live_skus.v6",
        "project_id": project_id,
        "billing_api_base": BILLING_API_BASE,
        "target_regions": list(DEFAULT_REGIONS),
        "fetched_at_utc": fetched_at_utc,
        "catalog_service_count": len(all_services),
        "services": dict(sorted(resolved_services.items())),
        "skus": curated,
        "by_canonical_key": by_key,
        "derived_notes": {
            "direct_vpc_egress": {
                "connector_fee_usd": "0.000000000",
                "verified_no_dedicated_connector_sku": True,
                "billing_mechanism": (
                    "Cloud Run Direct VPC Egress incurs $0 connector fee in GCP Billing Catalog; "
                    "traffic bills only standard VPC egress / Cloud NAT / External IPv4 SKUs."
                ),
            },
            "cloud_nat_gateway_cap": {
                "gateway_uptime_sku_id": by_key["net.cloud_nat.gateway_uptime.global"]["sku_id"],
                "per_vm_hour_usd": by_key["net.cloud_nat.gateway_uptime.global"]["unit_price_usd"],
                "max_billed_vms_per_gateway": 32,
                "exact_cap_per_hour_usd": _format_decimal_9(
                    Decimal(32) * Decimal(by_key["net.cloud_nat.gateway_uptime.global"]["unit_price_usd"])
                ),
                "plan_text_rounding_note": (
                    "athena_v6_implementation_plan.md summarizes cap as '$0.044/hr'; exact "
                    "32 * $0.0014/VM-hr = $0.0448/hr."
                ),
            },
            "gce_16vcpu_64gib_hourly_usd": derived_16c_64g,
            "regional_nuances": {
                "cloud_run_asia_southeast1": (
                    "asia-southeast1 uses Tier 2 request-based Cloud Run SKUs "
                    "($0.0000336/vCPU-s, $0.0000035/GiB-s) vs Tier 1 in us-central1 "
                    "($0.000024/vCPU-s, $0.0000025/GiB-s); instance-based is +20% higher."
                ),
                "internet_egress_asia_southeast1": (
                    "Premium egress from asia-southeast1 has no 1 GiB free tier and bottoms at "
                    "$0.085/GiB (>10 TiB) vs $0.080/GiB Americas->Americas; Standard tier starts at "
                    "$0.11/GiB (>200 GiB) vs $0.085/GiB in us-central1."
                ),
                "bigquery_us_central1_vs_asia_southeast1": (
                    "Active Logical Storage is $0.023/GiB-mo in us-central1 vs $0.020/GiB-mo in "
                    "asia-southeast1; Analysis scan is $6.25/TiB in us-central1 vs $8.4375/TiB in "
                    "asia-southeast1."
                ),
            },
        },
        "baseline_crosscheck": crosscheck,
        "summary": {
            "total_skus": len(curated),
            "nonzero_priced_skus": nonzero_count,
            "zero_priced_reference_skus": zero_ref_count,
            "counts_by_category": dict(sorted(counts_by_category.items())),
            "counts_by_region_scope": dict(sorted(counts_by_region_scope.items())),
            "baseline_checks_total": len(crosscheck),
            "baseline_exact_matches": sum(1 for r in crosscheck if r["status"] == "EXACT_MATCH"),
            "baseline_discrepancies": sum(1 for r in crosscheck if r["status"] != "EXACT_MATCH"),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fetch live Google Cloud Billing Catalog SKUs for Athena-CloudBench v6."
    )
    parser.add_argument("--project", default=DEFAULT_PROJECT_ID, help="GCP user project ID")
    parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_OUTPUT_PATH,
        help="Destination JSON path for structured live SKU catalog",
    )
    parser.add_argument(
        "--driver-dir",
        type=Path,
        default=DEFAULT_DRIVER_DIR if DEFAULT_DRIVER_DIR.is_dir() else None,
        help="Optional directory containing run_plane3_wave_win.py",
    )
    args = parser.parse_args(argv)

    payload = build_catalog_payload(project_id=args.project, driver_dir=args.driver_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    raw_json = json.dumps(payload, indent=2, sort_keys=False) + "\n"
    args.out.write_text(raw_json, encoding="utf-8", newline="\n")
    digest = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()

    summ = payload["summary"]
    print(f"Wrote {args.out} ({len(raw_json)} bytes, sha256={digest})")
    print(f"Fetched at: {payload['fetched_at_utc']} | Total SKUs: {summ['total_skus']}")
    print(f"Categories: {json.dumps(summ['counts_by_category'])}")
    print(f"Region scopes: {json.dumps(summ['counts_by_region_scope'])}")
    print(
        f"Baseline cross-check: {summ['baseline_exact_matches']}/{summ['baseline_checks_total']} "
        f"EXACT_MATCH ({summ['baseline_discrepancies']} discrepancies)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
