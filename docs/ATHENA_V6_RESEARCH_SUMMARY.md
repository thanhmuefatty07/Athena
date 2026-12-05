# Athena-CloudBench v6 Research Summary & vNext Remediation Basis

> **Archive**: `results/athena-cloudbench-v6-summary/` (`3.40 MiB` compact verified summary, `0` Parquet files, verified via `shasum -a 256 -c SHA256SUMS.txt`).
> **Provenance**: Branched from `wip/athena-cloudbench-v6` (`4d22796a61590efc0954b38f9483f99ce568e962`), preserving frozen Phase-A baseline `61a9cad911a05cdaf593db87ddbfdf2161d37481` (`src/`, `results/core-research-cloud-024/`, root `Cargo.toml`, root `Cargo.lock`) bit-for-bit untouched.
> **Contract**: `6.0.0` (`contract_sha256`: `c69a30d63c7ab8772827e1dd0a02a93b11736b64927b9500e0ae2915a7ac6468`, `bundle_digest_sha256`: `f26c0c0028d78710b1ff526510e46d67c8875fe18937730ce6c54fca1c9ee83b`).

---

## 1. Verified Empirical Scale & Cross-Plane Integrity

Athena-CloudBench v6 completed dual blind adversarial audits with **`BLOCKING_DEFECT_COUNT = 0`**, **`athena-stats verify-ledger --strict` violations = `0`**, and DuckDB **`v_cross_plane_integrity_audit_v6 = 0`**.

| Plane | Environment / Waves | Verified Rows | SHA-256 Receipts | Key Evidence |
| :--- | :--- | ---: | ---: | :--- |
| **Plane 1 (Mac)** | Apple M1 Pro (`arm64`) | `4,094,275` | `121` | `29,104` `doc_records`, `3,307,112` `oracle_score_rows`, `729,660` `contender_outputs`, `28,000` `memory_samples`, `96` `cost_projection_rows` |
| **Plane 1 (Linux)** | Debian 13 OrbStack (`aarch64`) | `6,080` | `98` | `glibc`/`jemalloc`/`mimalloc` allocator soak (`500` docs), `tc-netem` H1/H2/TLS matrix; caught `CATCH-LINUX-SINGLEFLIGHT-2` pre-cloud |
| **Plane 2 (CI)** | GitHub Actions Run `47476986386` | — | `1` | **`5/5` GREEN** (`audit`, `nightly-sanitizers-loom-fuzz`, `linux-x86_64-fast-gate (1.99.1)`, `linux-arm64-fast-gate`, `linux-x86_64-fast-gate (stable)`) + SARIF v2.1.0 artifact (`29` rules, `91` results) |
| **Plane 3 (GCP)** | Ephemeral Waves `W1v6`–`W5v6` (`x86_64` + `ARM64`, zero orphans) | `212,658` (+ `4,028` `mode_cpu`) | `556` | `80,230` (`c4`), `52,130` (`c4a`), `80,298` (`n4`) core rows across `W1v6`, `W2v6`, `W2b_v6`, `W3v6`, `W4v6`, plus live Cloud Run `W5v6` |
| **Total** | **3 Planes / 9 Verified Sub-Planes** | **`4,313,013`** (`4,317,041` w/ `mode_cpu`) | **`776`** | `0` ledger violations, `0` DuckDB audit violations, `0` GCP orphans |

### Plane 3 Wave Matrix (`W1v6–W5v6`)

| Wave | Topology / Target | Arch | Receipts | Headline Verified Findings |
| :--- | :--- | :--- | ---: | :--- |
| **`W1v6`** | `c4-standard-16-lssd` (Intel Xeon 6985P-C @ 2.30 GHz) | `x86_64` | `133` | PMU `perf` verified (`2.86` IPC on Rust `1.100` `x86-64-v3`), allocator & extraction CPU profiling across `21` Parquet shards |
| **`W2v6`** | `c4a-standard-16-lssd` (Google Axion @ 3.0 GHz) | `aarch64` | `113` | ARM64 extraction, memory/RSS & allocator parity across `15` Parquet shards; lowest L1 compute TCO (`$1,267/mo` vs `$1,406/mo` on C4 at `1M` req) |
| **`W2b_v6`** | `n4-standard-16` (Intel Xeon Platinum 8581C @ 2.10 GHz) | `x86_64` | `133` | Cost-optimized x86_64 parity across `21` Parquet shards |
| **`W3v6`** | 2-VM VPC Matrix (`c4-standard-16-lssd`) | `x86_64` | `88` | TLS `aws-lc-rs` p50 `632 us` vs `ring` `1,847 us` (`2.92x` faster); QUIC-H3 p50 `52 us`; `Accept: text/markdown` `96.11%` byte reduction; C2 Poisson/Hawkes `0` candidate errors (`100%` follower survival vs `633`/`879` baseline errors); C6 bandit reward `1,530.85` vs `799.85`; C7 `512`-client WAN `0` errors (`1,496 / 1,128 / 659` RPS @ `1/40/180 ms`); C8 & C9 PASS (`0` gated packets, `0` SSRF egress) |
| **`W4v6`** | 2-VM VPC Matrix (`c4a-standard-16-lssd`) | `aarch64` | `88` | TLS `aws-lc-rs` p50 `725 us` vs `ring` `1,761 us` (`2.43x` faster); QUIC-H3 p50 `58 us`; `Accept: text/markdown` `96.11%` byte reduction; C2 `0` candidate errors (`100%` follower survival vs `825`/`1,092` baseline errors); C6 `1,530.85` vs `799.85`; C7 `0` errors (`1,489 / 1,126 / 668` RPS @ `1/40/180 ms`); C8 & C9 PASS |
| **`W5v6`** | Live Cloud Run (`us-central1`, `2 vCPU / 1 GiB / conc=32`, request-based) | `x86_64` | `1` | Default egress: cold start `537.0 ms`, warm p50 `391.6 ms`, `$1.06 / 1M req` vs Direct VPC Egress: cold start `1,174.6 ms` (`+637.6 ms`), warm p50 `504.3 ms` (`+112.7 ms`), `$9.16 / 1M req` (`+$8.10 / 1M req` Cloud NAT + compute tax); `zero_orphans_verified = true` |

### Plane 2 CI Verification (`GHA 47476986386` — `5/5` GREEN)

All five workflow jobs succeeded on run `47476986386`:
- `audit` (`16/16` steps)
- `nightly-sanitizers-loom-fuzz` (`14/14` steps — ASan/TSan/Loom/proptest/fuzz)
- `linux-x86_64-fast-gate (1.99.1)` (`16/16` steps — MSRV `1.99.1` pin)
- `linux-arm64-fast-gate` (`12/12` steps)
- `linux-x86_64-fast-gate (stable)` (`12/15` steps, conclusion `success`)

Security posture also verified via SARIF v2.1.0 (`athena-sec-fuzz-sarif-47476986386`, `21,746 B`, `29` rules / `91` results integrating `cloudflare/security-audit-skill`, `Claude-BugHunter`, and `codex-security`).

---

## 2. Seven-Layer TCO Model & Empirical Token Economics

The v6 economic ledger (`96` scenarios x `10,000` Monte Carlo trials = **`960,000` trials**) spans `1M / 10M / 100M / 1B` monthly requests, `us-central1` and `asia-southeast1`, `gce_c4a-standard-16`, `gce_c4-standard-16`, and `cloud_run_request_based` across LLM pricing tiers `$0.00–$15.00 / 1M tokens`:

- **Compute & Network Baseline (`1M req/mo`, `us-central1`, `$0.15/1M` LLM tier)**:
  - `gce_c4a-standard-16` (Direct IP): p50 **`$1,267.36 / mo`** (`$1.27 / 1k req`, `$0.001378 / VGA`)
  - `gce_c4-standard-16` (Cloud NAT): p50 **`$1,406.09 / mo`** (`$1.41 / 1k req`, `$0.001528 / VGA`)
  - Cloud Run Request-Based (`W5v6` live): Default Egress **`$1.06 / 1M req`** vs Direct VPC Egress **`$9.16 / 1M req`** (`+$8.10 / 1M req` NAT tax).
- **Empirical Layer-6 LLM Token Savings (`cc_warc_10k_confirm`, `n = 6,030`)**:
  - Baseline `61a9cad` mean `o200k` tokens/doc: `2,089.66`
  - `candidate_v6_full` mean `o200k` tokens/doc: `1,293.33` (**`-796.34` tokens/doc = `38.11%` reduction**)
  - Monthly Layer-6 LLM savings at `$3.00 / 1M tokens`: **`$2,389`** (`1M` req), **`$23,890`** (`10M`), **`$238,901`** (`100M`), **`$2,389,006`** (`1B`).
- **Causal Attribution (Shapley / Owen over `560` dev docs, `233` coalitions, `10,978` confirm PSUs strictly excluded)**:
  - Top composite-utility drivers: `src_proj_001_iterative_depth_bound` (`0.0951`), `src_ipi_001_cloaked_ipi_sanitizer` (`0.0950`), `d14_src_orch_004_encoding_rs` (`0.0933`), and `d3_single_pass_cetd` (`0.0042`).

---

## 3. Why `57/57 HOLD` & Direct vNext Remediation Targets

In `unified_3plane/decision_bundle_v6_3plane.json`, all **`57/57`** decision items (`14` core, `6` language panels, `24` interactions, `13` libraries) resolved to **`HOLD`** with `ledger_clean = true`. In `unified_3plane/stats_summary_v6_3plane.json` (`candidate_v6_full`, `B = 100,000` bootstrap draws), `11/16` metrics achieved `PASS_PERFORMANCE`, `4/16` resolved to `HOLD` (`teds`, `s_teds`, `grits_top`, `grits_cont`), and `1/16` honestly resolved to `REJECT` (`full_token_recall`, `regret_delta = +0.013159`).

Rather than waiving gates, v6 surfaced **5 concrete empirical gaps** that directly dictate the **Athena vNext Production Core (`crates/`)** architecture:

| ID | Severity | Verified v6 Empirical Evidence | Athena vNext Production Remediation Target |
| :--- | :--- | :--- | :--- |
| **`REG-D2-MATHML`** | Critical | `wikimedia_full` (`n = 2,235`): `candidate_v6_full` Tier-2 AST dropped to `0.1006` vs frozen `61a9cad` `0.9784` because `<annotation encoding="application/x-tex">` was stripped. | **`crates/athena-core`**: Preserve `<annotation encoding="application/x-tex">` and MathML semantics during iterative DOM projection; add regression tests asserting AST parity `>= 0.98`. |
| **`GAP-TABLE-SERIALIZATION`** | Warning | `wikimedia_full` spanned tables (`n = 1,075`): Athena plain-text `TEDS = 0.0010` vs Trafilatura pipe-Markdown `TEDS = 0.3847` (`S-TEDS = 0.3311`, `GriTS_Top = 0.4045`). | **`crates/athena-core`**: Ship `CompactGroundedTable` + `HeaderDictionary` with WHATWG §4.9.12 tolerant 2D span resolution and structured Markdown/JSON/HTML table serializers (`OutputFormat`). |
| **`GAP-NQ-RERANK-ROUTING`** | Warning | `nq_full` (`n = 4,674`): raw extractor `hit@5 = 0.0214` vs dedicated `L05` reranker `hit@5 = 0.2935` (`nq_short_f1@5 = 0.4220`). | **`crates/athena-rank`**: Pair fast lexical BM25F/RRF with clean `PassageReranker` trait and optional `reranker-onnx` (`fastembed`) routing driven by `QueryMode`. |
| **`CATCH-LINUX-SINGLEFLIGHT-2`** | Critical | Multi-core Linux ARM64 (`10` vCPU): `Notify::notify_waiters()` without stored permit caused `40%` (`2/5`) lost-wakeup deadlocks under burst load. | **`crates/athena-net`**: Implement race-free, Loom-verified `SingleFlight` coalescing with safe waiter notification and zero follower drops. |
| **`FINDING-W5-DIRECTVPC-TAX`** | Info | Cloud Run `us-central1`: Direct VPC Egress adds `+637.6 ms` cold start, `+112.7 ms` warm p50, and `+$8.10 / 1M req` Cloud NAT overhead. | **`crates/athena-core` (`traits.rs`) + `crates/athena-net`**: Keep core retrieval decoupled behind clean async `EgressTransport` / `BrowserFallback` / `SearchProvider` / `QualityJudge` traits; default to `tls-aws-lc` (`2.4–2.9x` faster TLS) and direct egress unless compliance mandates VPC NAT. |
| **`full_token_recall` REJECT** | Warning | `stats_summary_v6_3plane.json`: `full_token_recall` `regret_delta = +0.013159` under aggressive boilerplate pruning. | **`crates/athena-core` + `crates/athena-rank`**: Calibrate CETD/density thresholds (informed by RSM-1 & Shapley) to recover full-token recall without forfeiting the `38.11%` Layer-6 token reduction. |

---

## 4. Compact Archive Manifest (`results/athena-cloudbench-v6-summary/`)

All files in `results/athena-cloudbench-v6-summary/` are lightweight JSON/HTML/checksum receipts (`0` `.parquet` files, total `3.40 MiB <= 6 MiB` budget):
- `explorer_v6.html` (`478,963 B`) — self-contained zero-external-dependency interactive Explorer v6 (`7/7` tabs verified)
- `ui_bundle_v6.json` (`680,380 B`) — master verified UI data bundle
- `provenance_ledger_v6.json` (`9,539 B`) — cross-plane provenance & `776` SHA-256 receipt counts
- `plane2/gha_run_v6.json` (`3,521 B`) — GHA run `47476986386` `5/5` GREEN receipt
- `unified_3plane/` — `analysis_v6_3plane.json`, `core_decisions_v6*.json`, `decision_bundle_v6*.json`, `library_decisions_v6*.json`, `stats_summary_v6*.json`, `verify_ledger_3plane.log`, and `SHA256SUMS.txt` (`10/10 OK`)
- `SHA256SUMS.txt` — top-level integrity manifest verifying all `15/15` files (`shasum -a 256 -c SHA256SUMS.txt`)
