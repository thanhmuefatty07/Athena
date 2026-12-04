#!/usr/bin/env bash
set -euo pipefail

# Offline differential git-scan + cross-run deduplication + SARIF v2.1.0 exporter
# + Cloudflare security-audit-skill validators for Athena-CloudBench v6.
#
# Key-free & 100% offline by default (matching `openai/codex-security` `cs export`
# SARIF v2.1.0 schema and publication-safety invariants). Pass `--live-codex` only
# when explicitly testing an authenticated `@openai/codex-security` installation.

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BENCH_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${BENCH_DIR}/.." && pwd)"

SOURCE_ROOT="${REPO_ROOT}"
OUT_DIR="${REPO_ROOT}/results/athena-cloudbench-v6/security"
BASE_REF=""
PREVIOUS_SARIF=""
AUDIT_DIR="${HOME}/athena_security_audit"
LIVE_CODEX=0
DIFF_ONLY=0
TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/target_v6_sec_fuzz}"

usage() {
  cat <<'EOF'
Usage: run_codex_security_sarif.sh [options]
  --source-root <dir>      Repository root (default: auto-detected)
  --out-dir <dir>          Output directory for results.sarif & summary JSON
  --base-ref <git-ref>     Git ref for differential scan (implies --diff-only)
  --diff-only              Restrict emitted SARIF to git-changed files vs --base-ref
  --previous-sarif <file>  Prior SARIF v2.1.0 file for cross-run deduplication
  --audit-dir <dir>        Cloudflare security-audit-skill root (default: ~/athena_security_audit)
  --live-codex             Optionally invoke local `codex-security` CLI if installed
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source-root) SOURCE_ROOT="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --base-ref) BASE_REF="$2"; DIFF_ONLY=1; shift 2 ;;
    --diff-only) DIFF_ONLY=1; shift ;;
    --previous-sarif) PREVIOUS_SARIF="$2"; shift 2 ;;
    --audit-dir) AUDIT_DIR="$2"; shift 2 ;;
    --live-codex) LIVE_CODEX=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

mkdir -p "${OUT_DIR}"
SARIF_OUT="${OUT_DIR}/results.sarif"
SUMMARY_OUT="${OUT_DIR}/sec_fuzz_summary.json"
CHANGED_LIST="${OUT_DIR}/changed_files.txt"
GIT_SHA="$(git -C "${SOURCE_ROOT}" rev-parse HEAD 2>/dev/null || echo '61a9cad911a05cdaf593db87ddbfdf2161d37481')"

SCAN_ARGS=(
  --source-root "${SOURCE_ROOT}"
  --output "${SARIF_OUT}"
  --summary-json "${SUMMARY_OUT}"
  --git-sha "${GIT_SHA}"
)

if [[ "${DIFF_ONLY}" -eq 1 ]]; then
  if [[ -z "${BASE_REF}" ]]; then
    BASE_REF="HEAD~1"
  fi
  git -C "${SOURCE_ROOT}" diff --name-only "${BASE_REF}..HEAD" > "${CHANGED_LIST}" || true
  SCAN_ARGS+=(--changed-files "${CHANGED_LIST}")
fi

if [[ -n "${PREVIOUS_SARIF}" && -f "${PREVIOUS_SARIF}" ]]; then
  SCAN_ARGS+=(--previous-sarif "${PREVIOUS_SARIF}")
fi

echo "[1/4] Building and running athena-sec-fuzz offline SARIF v2.1.0 exporter..."
CARGO_TARGET_DIR="${TARGET_DIR}" cargo run \
  --manifest-path "${BENCH_DIR}/Cargo.toml" \
  --quiet \
  -p athena-sec-fuzz \
  --bin athena-sec-fuzz \
  -- scan "${SCAN_ARGS[@]}"

echo "[2/4] Validating SARIF v2.1.0 via Rust CLI & independent Python schema checks..."
CARGO_TARGET_DIR="${TARGET_DIR}" cargo run \
  --manifest-path "${BENCH_DIR}/Cargo.toml" \
  --quiet \
  -p athena-sec-fuzz \
  --bin athena-sec-fuzz \
  -- validate-sarif "${SARIF_OUT}"

python3 - "${SARIF_OUT}" <<'PY'
import json, pathlib, re, sys

sarif_path = pathlib.Path(sys.argv[1])
doc = json.loads(sarif_path.read_text(encoding="utf-8"))

assert doc.get("version") == "2.1.0", f"unexpected version: {doc.get('version')}"
assert "sarif-schema-2.1.0" in str(doc.get("$schema", "")), "missing SARIF 2.1.0 $schema"
assert "externalPropertyFileReferences" not in doc, "forbidden externalPropertyFileReferences"

runs = doc.get("runs")
assert isinstance(runs, list) and len(runs) >= 1, "runs must be non-empty array"

total_results = 0
for run_idx, run in enumerate(runs):
    assert "originalUriBaseIds" not in run, f"runs[{run_idx}] has forbidden originalUriBaseIds"
    assert "externalPropertyFileReferences" not in run, f"runs[{run_idx}] has forbidden externalPropertyFileReferences"
    driver = run["tool"]["driver"]
    rules = {r["id"]: r for r in driver["rules"]}
    assert len(rules) == 29, f"expected 29 SARIF rules, got {len(rules)}"

    seen_fps = set()
    for res_idx, res in enumerate(run["results"]):
        total_results += 1
        assert res["ruleId"] in rules, f"unknown ruleId {res['ruleId']}"
        assert res["level"] in ("error", "warning", "note", "none"), f"invalid level {res['level']}"
        pf = res["partialFingerprints"]
        fp = pf.get("codexSecurity/v1", "")
        line_hash = pf.get("primaryLocationLineHash", "")
        assert fp and fp not in seen_fps, f"duplicate/missing codexSecurity/v1 at {res_idx}"
        assert line_hash, f"missing primaryLocationLineHash at {res_idx}"
        seen_fps.add(fp)
        for loc in res["locations"]:
            uri = loc["physicalLocation"]["artifactLocation"]["uri"]
            assert not uri.startswith("/"), f"absolute URI forbidden: {uri}"
            assert "://" not in uri and not uri.startswith("file:"), f"URI scheme forbidden: {uri}"
            assert "\\" not in uri, f"backslash forbidden: {uri}"
            assert ".." not in uri.split("/"), f"traversal forbidden: {uri}"
            assert loc["physicalLocation"]["region"]["startLine"] >= 1
        sev_str = res["properties"]["security-severity"]
        sev_val = float(sev_str)
        assert 0.0 <= sev_val <= 10.0, f"security-severity out of range: {sev_str}"

print(f"PYTHON_SARIF_V2_1_0_VALID: runs={len(runs)} rules=29 results={total_results}")
PY

echo "[3/4] Running Cloudflare security-audit-skill validators..."
NODE_BIN="/opt/homebrew/bin/node"
if [[ ! -x "${NODE_BIN}" ]]; then
  NODE_BIN="$(command -v node || true)"
fi

if [[ -n "${NODE_BIN}" && -f "${AUDIT_DIR}/tools/cloudflare/validate-findings.cjs" ]]; then
  "${NODE_BIN}" "${AUDIT_DIR}/tools/cloudflare/validate-findings.cjs" "${AUDIT_DIR}/run-01/findings_src.json"
  "${NODE_BIN}" "${AUDIT_DIR}/tools/cloudflare/validate-findings.cjs" "${AUDIT_DIR}/run-01/findings.json"
  "${NODE_BIN}" "${AUDIT_DIR}/tools/cloudflare/validate-coverage-ledger.cjs" "${AUDIT_DIR}/run-01/coverage-ledger.json"
else
  echo "WARN: Cloudflare validator scripts or Node not found at ${AUDIT_DIR}; skipping." >&2
fi

echo "[4/4] Optional live codex-security check..."
if [[ "${LIVE_CODEX}" -eq 1 ]]; then
  if command -v codex-security >/dev/null 2>&1; then
    codex-security export "${OUT_DIR}" --export-format sarif --source-root "${SOURCE_ROOT}" --output "${OUT_DIR}/codex_live.sarif"
  else
    echo "ERROR: --live-codex requested but codex-security CLI is not installed" >&2
    exit 2
  fi
else
  echo "OFFLINE_MODE_OK: key-free SARIF v2.1.0 export complete -> ${SARIF_OUT}"
fi
