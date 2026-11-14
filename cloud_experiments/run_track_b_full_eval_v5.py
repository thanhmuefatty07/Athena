#!/usr/bin/env python3
"""Track B Full & Smoke Multi-Process Resumable Evaluation Runner for Athena-CloudBench v5.

Evaluates pinned Track B contenders (`athena_core`, `trafilatura`, `readability`,
`justext`, `resiliparse`, and optional installed extractors if requested/present)
across all 8 pinned v5 corpora:
  1. `wcxb` (`1,869`: `1,358` dev + `511` test)
  2. `webmainbench` (`545`, sanitized once upstream)
  3. `nq` (`7,830`, 3-tier retrieval + 5-fold PSU OOF calibration)
  4. `wikimedia` (`Wikimedia-API`, `240` balanced D2 MathML + RelTable SQL pages)
  5. `uniscript12` (`240` records across 12 script families)
  6. `cc_warc` (`15` Common Crawl `CC-MAIN-2026-43` WARC segments)
  7. `non_utf8` (real non-UTF-8 WHATWG transcoding corpus from pinned WARCs)
  8. `pathological_4mib` (pinned poison pills + `>4 MiB` HTML admission-cap stress)

Every non-smoke missing corpus or missing requested contender fails closed with
`RuntimeError` (never fabricates mock/synthetic scores). Completed shards write
atomically under `--output-dir/checkpoints/` so `--resume` skips completed shards
and reproduces identical deterministic aggregates.
"""
from __future__ import annotations

import os

os.environ.setdefault("VECLIB_MAXIMUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
import gzip
import hashlib
import importlib.metadata
import importlib.util
import json
import math
import multiprocessing
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Sequence

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import numpy as np

from cloud_experiments import causal_discovery_v5 as causal_v5
from cloud_experiments import leakage
from cloud_experiments import oracles_v5
from cloud_experiments import stage_ir_v5
from cloud_experiments import stats_v5
from cloud_experiments import tier_b
from cloud_experiments import warc_ingest


CORE_HTML_BYTES = 4 * 1024 * 1024
FIXTURE_JSON_BYTES = 8 * 1024 * 1024
_MACOS_SANDBOX_PROFILE = "(version 1)(allow default)(deny network*)"

ALL_DATASETS: tuple[str, ...] = (
    "wcxb",
    "webmainbench",
    "nq",
    "wikimedia",
    "uniscript12",
    "cc_warc",
    "non_utf8",
    "pathological_4mib",
)

KNOWN_CONTENDERS: tuple[str, ...] = (
    "athena_core",
    "athena_core:main_content_v1",
    "athena_core:full_dom",
    "trafilatura",
    "trafilatura:favor_recall",
    "readability",
    "justext",
    "resiliparse",
    "clean_html",
    "athena_lexbor",
    "goose3",
    "boilerpy3",
    "beautifulsoup",
)

DEFAULT_AUTO_CONTENDERS: tuple[str, ...] = (
    "athena_core",
    "trafilatura",
    "readability",
    "justext",
    "resiliparse",
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _atomic_write_json(path: Path, obj: Any) -> None:
    payload = (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    _atomic_write_bytes(path, payload)


def _make_psu_resolver(pinned_root: Path) -> stats_v5.CorpusPsuResolver:
    psl = pinned_root / "psl" / "public_suffix_list.dat"
    if psl.is_file():
        return stats_v5.CorpusPsuResolver(psl_path=psl)
    return stats_v5.CorpusPsuResolver()


def resolve_pinned_and_data_roots(
    pinned_root_arg: Path | str | None = None,
    data_root_arg: Path | str | None = None,
) -> tuple[Path, Path]:
    """Resolve pinned v5 artifacts root and sibling benchmark data root cleanly."""
    if pinned_root_arg is not None:
        pinned_root = Path(pinned_root_arg).expanduser().resolve()
    else:
        pinned_root = stats_v5.resolve_default_pinned_root().expanduser()

    if data_root_arg is not None:
        data_root = Path(data_root_arg).expanduser().resolve()
    elif os.environ.get("ATHENA_DATA_ROOT"):
        data_root = Path(os.environ["ATHENA_DATA_ROOT"]).expanduser().resolve()
    elif (pinned_root / "wcxb").exists() or (pinned_root / "nq").exists():
        data_root = pinned_root
    elif pinned_root.name == "v5_pinned" and pinned_root.parent.exists():
        data_root = pinned_root.parent
    elif Path("/Users/ngohuy/athena_data").exists():
        data_root = Path("/Users/ngohuy/athena_data")
    else:
        data_root = pinned_root

    cache_dir = pinned_root / "tiktoken_cache"
    if "TIKTOKEN_CACHE_DIR" not in os.environ and cache_dir.is_dir():
        os.environ["TIKTOKEN_CACHE_DIR"] = str(cache_dir)
    return pinned_root, data_root


def resolve_core_probe_bin(data_root: Path, pinned_root: Path, explicit_bin: Path | str | None = None) -> Path | None:
    if explicit_bin is not None:
        p = Path(explicit_bin).expanduser()
        return p if p.is_file() else None
    env_bin = os.environ.get("ATHENA_CORE_PROBE_BIN")
    if env_bin:
        p = Path(env_bin).expanduser()
        return p if p.is_file() else None
    for cand in (
        data_root / "v5_track_b_full_eval" / "bin" / "core_probe",
        data_root / "bin" / "core_probe",
        data_root / "bin" / "core_probe-e357d78f53f6a365",
        pinned_root / "bin" / "core_probe",
    ):
        if cand.is_file():
            return cand
    return None


def inspect_contender_registry(
    requested: Sequence[str],
    *,
    data_root: Path,
    pinned_root: Path,
    explicit_core_probe: Path | str | None = None,
) -> tuple[list[str], dict[str, dict[str, Any]]]:
    """Verify requested contenders exist with pinned versions/fairness configs; fail closed if missing."""
    core_probe_bin = resolve_core_probe_bin(data_root, pinned_root, explicit_core_probe)
    core_meta: dict[str, Any] = {}
    if core_probe_bin is not None:
        core_meta = {
            "binary_path": str(core_probe_bin),
            "binary_bytes": int(core_probe_bin.stat().st_size),
            "binary_sha256": _sha256_file(core_probe_bin),
            "core_html_cap_bytes": CORE_HTML_BYTES,
            "fixture_json_cap_bytes": FIXTURE_JSON_BYTES,
        }

    def _pkg_ver(dist_name: str, import_name: str) -> str | None:
        if importlib.util.find_spec(import_name) is None:
            return None
        try:
            return importlib.metadata.version(dist_name)
        except importlib.metadata.PackageNotFoundError:
            return "installed"

    lexbor_bin = None
    for cand in (data_root / "bin" / "athena_lexbor", pinned_root / "bin" / "athena_lexbor"):
        if cand.is_file():
            lexbor_bin = cand
            break

    availability: dict[str, dict[str, Any] | None] = {
        "athena_core": (
            {
                **core_meta,
                "stage": "cloud-024+html-table",
                "boilerplate": "cetd_entropy_v1",
                "mode": "default",
                "version": f"core_probe:{core_meta['binary_sha256'][:16]}",
            }
            if core_probe_bin is not None
            else None
        ),
        "athena_core:main_content_v1": (
            {
                **core_meta,
                "stage": "cloud-024+html-table",
                "boilerplate": "main_content_v1",
                "mode": "default",
                "version": f"core_probe:{core_meta['binary_sha256'][:16]}",
            }
            if core_probe_bin is not None
            else None
        ),
        "athena_core:full_dom": (
            {
                **core_meta,
                "stage": "cloud-024+html-table",
                "boilerplate": "full_dom",
                "mode": "favor_recall",
                "version": f"core_probe:{core_meta['binary_sha256'][:16]}",
            }
            if core_probe_bin is not None
            else None
        ),
        "trafilatura": (
            {
                "version": _pkg_ver("trafilatura", "trafilatura"),
                "adapter": "stage_ir_v5.adapt_trafilatura",
                "mode": "default",
                "include_tables": True,
            }
            if _pkg_ver("trafilatura", "trafilatura") is not None
            else None
        ),
        "trafilatura:favor_recall": (
            {
                "version": _pkg_ver("trafilatura", "trafilatura"),
                "adapter": "stage_ir_v5.adapt_trafilatura",
                "mode": "favor_recall",
                "include_tables": True,
            }
            if _pkg_ver("trafilatura", "trafilatura") is not None
            else None
        ),
        "readability": (
            {
                "version": _pkg_ver("readability-lxml", "readability"),
                "adapter": "stage_ir_v5.adapt_readability",
                "mode": "default",
            }
            if _pkg_ver("readability-lxml", "readability") is not None
            else None
        ),
        "justext": (
            {
                "version": _pkg_ver("jusText", "justext"),
                "adapter": "stage_ir_v5.adapt_justext",
                "mode": "default",
                "script_aware_stoplist": True,
            }
            if _pkg_ver("jusText", "justext") is not None
            else None
        ),
        "resiliparse": (
            {
                "version": _pkg_ver("Resiliparse", "resiliparse"),
                "adapter": "stage_ir_v5.adapt_resiliparse",
                "mode": "default",
                "preserve_formatting": "minimal_html",
            }
            if _pkg_ver("Resiliparse", "resiliparse") is not None
            else None
        ),
        "clean_html": {
            "version": f"lxml:{_pkg_ver('lxml', 'lxml') or 'unknown'}",
            "adapter": "stage_ir_v5.adapt_clean_html",
            "mode": "default",
            "role": "internal_dom_reference",
        },
        "athena_lexbor": (
            {"binary_path": str(lexbor_bin), "version": _sha256_file(lexbor_bin)[:16]}
            if lexbor_bin is not None
            else None
        ),
        "goose3": ({"version": _pkg_ver("goose3", "goose3")} if _pkg_ver("goose3", "goose3") else None),
        "boilerpy3": ({"version": _pkg_ver("boilerpy3", "boilerpy3")} if _pkg_ver("boilerpy3", "boilerpy3") else None),
        "beautifulsoup": (
            {"version": _pkg_ver("beautifulsoup4", "bs4")} if _pkg_ver("beautifulsoup4", "bs4") else None
        ),
    }

    req_list = list(requested)
    if req_list == ["auto"]:
        selected = [cid for cid in DEFAULT_AUTO_CONTENDERS if availability.get(cid) is not None]
        if "athena_core" not in selected and core_probe_bin is None:
            raise RuntimeError(
                "Pinned `athena_core` (`core_probe`) binary was not found under "
                f"{data_root} or {pinned_root}; refusing to run Track B without core_probe."
            )
        if not selected:
            raise RuntimeError("No Track B contenders are installed or pinned on this host.")
    else:
        selected = []
        for cid in req_list:
            if cid not in KNOWN_CONTENDERS:
                raise RuntimeError(f"Unknown contender {cid!r}; valid choices: {', '.join(KNOWN_CONTENDERS)}")
            if availability.get(cid) is None:
                raise RuntimeError(
                    f"Requested contender {cid!r} is NOT installed or pinned on this machine "
                    f"(checked core_probe={core_probe_bin}, Python environment packages). "
                    "Refusing to synthesize fake scores."
                )
            if cid not in selected:
                selected.append(cid)

    versions = {cid: dict(availability[cid]) for cid in selected if availability[cid] is not None}
    return selected, versions


def _core_probe_argv(binary: Path, stage: str) -> list[str]:
    argv = [str(binary), stage, "-", "0"]
    if sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").is_file():
        return ["/usr/bin/sandbox-exec", "-p", _MACOS_SANDBOX_PROFILE, *argv]
    return argv


def _sandboxed_probe_runner(argv: Sequence[str], payload: bytes, timeout: float) -> tuple[int, bytes, bytes]:
    cmd = list(argv)
    if sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").is_file() and cmd[0] != "/usr/bin/sandbox-exec":
        cmd = ["/usr/bin/sandbox-exec", "-p", _MACOS_SANDBOX_PROFILE, *cmd]
    try:
        proc = subprocess.run(cmd, input=payload, capture_output=True, timeout=timeout, check=False)
        return int(proc.returncode), bytes(proc.stdout or b""), bytes(proc.stderr or b"")
    except subprocess.TimeoutExpired:
        return 124, b"", b"timeout"


def _cloud024_and_tables_to_stage_ir(
    html_str: str,
    *,
    core_probe_bin: Path,
    doc_id: str,
    source_url: str,
    boilerplate: str,
    mode: stage_ir_v5.ContenderMode = "default",
    contender_id: str = "athena_core",
    query: str = "main content",
    extract_tables: bool = True,
    timeout: float = 30.0,
) -> tuple[stage_ir_v5.AthenaStageIR, str, str]:
    """Run pinned `core_probe cloud-024` (and `html-table` when tables exist) into `AthenaStageIR`."""
    raw_bytes = (html_str or "").encode("utf-8", errors="replace")
    if len(raw_bytes) > CORE_HTML_BYTES:
        return (
            stage_ir_v5.AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=contender_id, mode=mode, blocks=()),
            "NOT_ADMITTED_HTML_CAP",
            f"html_bytes={len(raw_bytes)} > {CORE_HTML_BYTES}",
        )

    sanitized_html = warc_ingest.sanitize_html_for_probe(html_str or "")
    norm_url = warc_ingest.normalize_probe_url(source_url or "https://athena.invalid/")
    fixture = {
        "html": sanitized_html,
        "url": norm_url,
        "archetype": "multihop_ir_contrastive_aae2",
        "query": (query or "main content")[:512],
        "boilerplate": boilerplate,
        "link_mode": "none",
    }
    payload = json.dumps(fixture, ensure_ascii=False).encode("utf-8")
    if len(payload) > FIXTURE_JSON_BYTES:
        return (
            stage_ir_v5.AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=contender_id, mode=mode, blocks=()),
            "NOT_ADMITTED_FIXTURE_CAP",
            f"fixture_bytes={len(payload)} > {FIXTURE_JSON_BYTES}",
        )

    try:
        proc = subprocess.run(
            _core_probe_argv(core_probe_bin, "cloud-024"),
            input=payload,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return (
            stage_ir_v5.AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=contender_id, mode=mode, blocks=()),
            "FAILED_TIMEOUT",
            f"timeout>{timeout}s",
        )

    if proc.returncode != 0:
        err_tail = (proc.stderr or b"")[-300:].decode("utf-8", "replace")
        state = "NOT_ADMITTED_HTML_CAP" if any(s in err_tail for s in warc_ingest._ADMISSION_CAP_SNIPPETS) else "FAILED_EXIT"
        return (
            stage_ir_v5.AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=contender_id, mode=mode, blocks=()),
            state,
            err_tail,
        )

    probe_out = json.loads(proc.stdout.decode("utf-8"))
    blocks: list[stage_ir_v5.StageBlock] = []
    links: list[stage_ir_v5.LinkItem] = []

    for ch in probe_out.get("chunks") or []:
        if not isinstance(ch, dict):
            continue
        role = str(ch.get("role") or "paragraph").lower()
        txt = str(ch.get("text") or "").strip()
        raw_hs = [str(h) for h in (ch.get("heading_stack") or []) if h]
        hp = tuple(raw_hs)
        if not txt:
            continue
        if role == "heading":
            lvl = max(1, min(6, len(hp) or 2))
            blocks.append(stage_ir_v5.Heading(level=lvl, path=hp or (txt,), text=txt))
        elif role == "preformatted":
            blocks.append(
                stage_ir_v5.Code(
                    lang=str(ch.get("code_language") or ""),
                    text=str(ch.get("text") or ""),
                    heading_path=hp,
                )
            )
        elif role in ("table_header", "table_cell"):
            blocks.append(stage_ir_v5.Paragraph(text=txt, heading_path=hp))
        else:
            blocks.append(stage_ir_v5.Paragraph(text=txt, heading_path=hp))
            for fm in stage_ir_v5._extract_inline_formulas_from_text(txt, hp):
                blocks.append(fm)

        for lk in ch.get("links") or []:
            if isinstance(lk, dict) and lk.get("href"):
                links.append(stage_ir_v5.LinkItem(href=str(lk["href"]), anchor_text=str(lk.get("text") or "")))

    for lk in probe_out.get("links") or []:
        if isinstance(lk, dict) and lk.get("href"):
            links.append(stage_ir_v5.LinkItem(href=str(lk["href"]), anchor_text=str(lk.get("text") or "")))

    if extract_tables and "<table" in sanitized_html.lower():
        tbl_res = tier_b.run_html_table_probe(
            sanitized_html,
            norm_url,
            core_probe_bin=core_probe_bin,
            timeout=timeout,
            runner=_sandboxed_probe_runner,
        )
        if isinstance(tbl_res, dict):
            for tbl in tbl_res.get("tables") or []:
                slot_rows = (tbl.get("grid") or {}).get("slots") or []
                raw_rows = tbl.get("rows") or []
                flat_cells: list[dict[str, Any]] = []
                row_types: list[str] = []
                for rr in raw_rows:
                    row_types.append(str(rr.get("group_type") or "tbody").lower())
                    for cell in rr.get("cells") or []:
                        flat_cells.append(cell)
                headers: list[tuple[str, ...]] = []
                body_rows: list[tuple[str, ...]] = []
                footer_rows: list[tuple[str, ...]] = []
                units: dict[str, str] = {}
                for r_idx, slot_row in enumerate(slot_rows):
                    vals: list[str] = []
                    for c_idx, cid_cell in enumerate(slot_row):
                        if isinstance(cid_cell, int) and 0 <= cid_cell < len(flat_cells):
                            cell_obj = flat_cells[cid_cell]
                            c_txt = str(cell_obj.get("text") or "")
                            if cell_obj.get("unit"):
                                units[str(c_idx)] = str(cell_obj["unit"])
                            vals.append(c_txt)
                        else:
                            vals.append("")
                    rt = row_types[r_idx] if r_idx < len(row_types) else "tbody"
                    if rt == "thead" or (
                        r_idx == 0
                        and any(flat_cells[i].get("tag") == "th" for i in slot_row if isinstance(i, int) and 0 <= i < len(flat_cells))
                    ):
                        headers.append(tuple(vals))
                    elif rt == "tfoot":
                        footer_rows.append(tuple(vals))
                    else:
                        body_rows.append(tuple(vals))
                if headers or body_rows:
                    blocks.append(
                        stage_ir_v5.Table(
                            grid_2d=tuple(body_rows),
                            headers=tuple(headers),
                            units=units,
                            caption=str(tbl.get("caption") or ""),
                            footer_rows=tuple(footer_rows),
                        )
                    )

    if links:
        blocks.append(stage_ir_v5.Links(items=tuple(links)))

    return (
        stage_ir_v5.AthenaStageIR(
            doc_id=doc_id,
            source_url=source_url,
            contender_id=contender_id,
            mode=mode,
            blocks=tuple(blocks),
        ),
        "OK",
        "",
    )


def run_contender(
    contender_id: str,
    html_str: str,
    *,
    doc_id: str,
    source_url: str,
    core_probe_bin: Path | None,
    query: str = "main content",
    extract_tables: bool = False,
    timeout: float = 30.0,
) -> tuple[stage_ir_v5.AthenaStageIR, str, str, float]:
    """Execute one real contender on HTML, returning `(AthenaStageIR, state, error, wall_ms)`."""
    t0 = time.perf_counter()
    raw_bytes_len = len((html_str or "").encode("utf-8", errors="replace"))

    if contender_id.startswith("athena_core"):
        if core_probe_bin is None or not core_probe_bin.is_file():
            raise RuntimeError(f"core_probe binary unavailable for {contender_id}")
        bp = "cetd_entropy_v1"
        mode: stage_ir_v5.ContenderMode = "default"
        if ":" in contender_id:
            bp = contender_id.split(":", 1)[1]
            if bp == "full_dom":
                mode = "favor_recall"
        ir, state, err = _cloud024_and_tables_to_stage_ir(
            html_str,
            core_probe_bin=core_probe_bin,
            doc_id=doc_id,
            source_url=source_url,
            boilerplate=bp,
            mode=mode,
            contender_id=contender_id,
            query=query,
            extract_tables=extract_tables,
            timeout=timeout,
        )
        return ir, state, err, (time.perf_counter() - t0) * 1000.0

    if raw_bytes_len > CORE_HTML_BYTES:
        empty_ir = stage_ir_v5.AthenaStageIR(
            doc_id=doc_id,
            source_url=source_url,
            contender_id=contender_id,
            mode="default",
            blocks=(),
        )
        return empty_ir, "NOT_ADMITTED_HTML_CAP", f"html_bytes={raw_bytes_len} > {CORE_HTML_BYTES}", (time.perf_counter() - t0) * 1000.0

    try:
        if contender_id == "trafilatura":
            ir = stage_ir_v5.adapt_trafilatura(html_str, doc_id=doc_id, source_url=source_url, mode="default")
        elif contender_id == "trafilatura:favor_recall":
            ir = stage_ir_v5.adapt_trafilatura(html_str, doc_id=doc_id, source_url=source_url, mode="favor_recall")
        elif contender_id == "readability":
            ir = stage_ir_v5.adapt_readability(html_str, doc_id=doc_id, source_url=source_url, mode="default")
        elif contender_id == "justext":
            ir = stage_ir_v5.adapt_justext(html_str, doc_id=doc_id, source_url=source_url, mode="default")
        elif contender_id == "resiliparse":
            ir = stage_ir_v5.adapt_resiliparse(html_str, doc_id=doc_id, source_url=source_url, mode="default")
        elif contender_id == "clean_html":
            ir = stage_ir_v5.adapt_clean_html(html_str, doc_id=doc_id, source_url=source_url, mode="default")
        else:
            raise RuntimeError(f"Unsupported or uninstalled contender {contender_id!r}")
        return ir, "OK", "", (time.perf_counter() - t0) * 1000.0
    except Exception as exc:
        empty_ir = stage_ir_v5.AthenaStageIR(
            doc_id=doc_id,
            source_url=source_url,
            contender_id=contender_id,
            mode="default",
            blocks=(),
        )
        return empty_ir, "FAILED_EXCEPTION", f"{type(exc).__name__}: {exc}"[:300], (time.perf_counter() - t0) * 1000.0


# ---------------------------------------------------------------------------
# Dataset Loaders (All 8 Track B Pinned Corpora — Strict Fail-Closed Discovery)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ShardSpec:
    shard_id: str
    dataset: str
    contender: str
    shard_index: int
    total_shards: int
    records: tuple[dict[str, Any], ...]


def _read_text_maybe_gz(path: Path) -> str:
    if path.name.endswith(".gz"):
        with gzip.open(path, "rb") as fh:
            return fh.read().decode("utf-8", errors="replace")
    return path.read_text(encoding="utf-8", errors="replace")


def _locate_first(paths: Sequence[Path]) -> Path | None:
    for p in paths:
        if p.exists():
            return p
    return None


def _build_wcxb_records(data_root: Path, pinned_root: Path, *, smoke: bool) -> list[dict[str, Any]]:
    wcxb_dir = _locate_first([
        pinned_root / "wcxb" / "v1.0",
        data_root / "wcxb" / "v1.0",
        pinned_root / "wcxb",
        data_root / "wcxb",
    ])
    if wcxb_dir is None or not (wcxb_dir / "metadata.json").is_file():
        raise RuntimeError(f"Pinned WCXB corpus missing under {data_root} / {pinned_root}")

    dev_info = oracles_v5.load_wcxb_split(wcxb_dir, "dev")
    test_info = oracles_v5.load_wcxb_split(wcxb_dir, "test")
    dev_recs = dev_info["records"]
    test_recs = test_info["records"]
    if not smoke and (len(dev_recs) + len(test_recs) != 1869):
        raise RuntimeError(f"WCXB expected 1,869 records, found {len(dev_recs) + len(test_recs)}")

    if smoke:
        dev_recs = dev_recs[:1]
        test_recs = [r for r in test_recs if r.get("is_unseen_domain_psu")][:1] or test_recs[:1]

    out: list[dict[str, Any]] = []
    for rec in [*dev_recs, *test_recs]:
        out.append({
            "doc_id": f"wcxb:{rec['split']}:{rec['id']}",
            "dataset": "wcxb",
            "split": rec["split"],
            "psu_id": rec["psu_id"],
            "is_unseen_domain_psu": bool(rec.get("is_unseen_domain_psu", False)),
            "page_type": rec.get("page_type", ""),
            "source_url": f"https://{rec['domain']}/" if rec.get("domain") else "https://wcxb.invalid/",
            "html_path": rec["html_path"],
            "ground_truth_path": rec["ground_truth_path"],
        })
    return out


def _build_webmainbench_records(data_root: Path, pinned_root: Path, *, smoke: bool) -> list[dict[str, Any]]:
    wmb_path = _locate_first([
        pinned_root / "webmainbench" / "5da0972e9b58" / "WebMainBench_545.jsonl",
        data_root / "webmainbench" / "5da0972e9b58" / "WebMainBench_545.jsonl",
        pinned_root / "webmainbench" / "WebMainBench_545.jsonl",
        data_root / "webmainbench" / "WebMainBench_545.jsonl",
    ])
    if wmb_path is None:
        raise RuntimeError(f"Pinned WebMainBench_545.jsonl missing under {data_root} / {pinned_root}")

    out: list[dict[str, Any]] = []
    with wmb_path.open("r", encoding="utf-8") as fh:
        for idx, line in enumerate(fh):
            if not line.strip():
                continue
            row = json.loads(line)
            out.append({
                "doc_id": f"wmb:{row.get('track_id', idx)}",
                "dataset": "webmainbench",
                "wmb_path": str(wmb_path),
                "line_index": idx,
                "track_id": str(row.get("track_id", idx)),
                "source_url": str(row.get("url") or "https://wmb.invalid/"),
            })
            if smoke and len(out) >= 2:
                break
    if not smoke and len(out) != 545:
        raise RuntimeError(f"WebMainBench expected 545 rows, got {len(out)}")
    return out


def _build_nq_records(data_root: Path, pinned_root: Path, *, smoke: bool) -> list[dict[str, Any]]:
    nq_path = _locate_first([
        pinned_root / "nq" / "nq_v2.jsonl.gz",
        data_root / "nq" / "nq_v2.jsonl.gz",
    ])
    if nq_path is None:
        raise RuntimeError(f"Pinned nq_v2.jsonl.gz missing under {data_root} / {pinned_root}")

    if smoke:
        selected: list[dict[str, Any]] = []
        ans_cnt = 0
        unans_cnt = 0
        with gzip.open(nq_path, "rt", encoding="utf-8") as fh:
            for idx, line in enumerate(fh):
                if not line.strip():
                    continue
                obj = json.loads(line)
                is_ans = bool(obj.get("long_answer_spans"))
                if (is_ans and ans_cnt < 1) or ((not is_ans) and unans_cnt < 1):
                    selected.append({
                        "doc_id": f"nq:{obj.get('id', idx)}",
                        "dataset": "nq",
                        "nq_path": str(nq_path),
                        "line_index": idx,
                        "source_url": str(obj.get("url") or ""),
                    })
                    if is_ans:
                        ans_cnt += 1
                    else:
                        unans_cnt += 1
                if ans_cnt >= 1 and unans_cnt >= 1:
                    break
                if idx >= 200 and len(selected) >= 2:
                    break
        return selected

    out: list[dict[str, Any]] = []
    with gzip.open(nq_path, "rt", encoding="utf-8") as fh:
        for idx, line in enumerate(fh):
            if not line.strip():
                continue
            obj = json.loads(line)
            out.append({
                "doc_id": f"nq:{obj.get('id', idx)}",
                "dataset": "nq",
                "nq_path": str(nq_path),
                "line_index": idx,
                "source_url": str(obj.get("url") or ""),
            })
    if len(out) != 7830:
        raise RuntimeError(f"NQ_v2 expected 7,830 rows, got {len(out)}")
    return out


def _select_wikimedia_records(
    data_root: Path,
    pinned_root: Path,
    *,
    smoke: bool,
    max_per_source_kind: int,
) -> list[dict[str, Any]]:
    wiki_dir = _locate_first([
        pinned_root / "wikimedia" / "20250320",
        data_root / "wikimedia" / "20250320",
        pinned_root / "wikimedia",
        data_root / "wikimedia",
    ])
    if wiki_dir is None:
        raise RuntimeError(f"Pinned Wikimedia-API dumps missing under {data_root} / {pinned_root}")

    if smoke:
        sources = [("simplewikibooks", wiki_dir / "simplewikibooks-NS0-20250320-ENTERPRISE-HTML.json.tar.gz", 1, 1, 800)]
    else:
        half = max(1, max_per_source_kind // 2)
        sources = [
            ("enwikibooks", wiki_dir / "enwikibooks-NS0-20250320-ENTERPRISE-HTML.json.tar.gz", half, half, 5000),
            ("viwikibooks", wiki_dir / "viwikibooks-NS0-20250320-ENTERPRISE-HTML.json.tar.gz", half, half, 5000),
            ("simplewikibooks", wiki_dir / "simplewikibooks-NS0-20250320-ENTERPRISE-HTML.json.tar.gz", half, half, 5000),
        ]

    rel_oracle = oracles_v5.RelTableSqlOracle()
    selected: list[dict[str, Any]] = []
    for sid, archive, n_math, n_table, scan_lim in sources:
        if not archive.is_file():
            raise RuntimeError(f"Missing Wikimedia archive {archive}")
        m_raw: list[tuple[str, Any, leakage.MathStripResult]] = []
        t_raw: list[tuple[str, Any]] = []
        scanned = 0
        for article in tier_b.iter_wikimedia_articles(archive, source_id=sid):
            scanned += 1
            if "<math" in article.html and len(m_raw) < n_math * 4:
                stripped = leakage.strip_math_leakage(article.html)
                valid_gold = [f for f in stripped.gold if f.gold_tex and leakage.normalize_tex(f.gold_tex)]
                if valid_gold:
                    k = tier_b._pick_key("math", f"{sid}:{article.identifier}:{article.name}")
                    m_raw.append(
                        (
                            k,
                            article,
                            leakage.MathStripResult(
                                stripped.html,
                                valid_gold,
                                stripped.removed,
                                stripped.unpaired_data_mw_tex,
                                stripped.math_tex_scripts,
                            ),
                        )
                    )
            if "<table" in article.html and "<th" in article.html and "<td" in article.html and len(t_raw) < n_table * 4:
                otables = rel_oracle.extract_tables_from_html(article.html, filter_presentation=True)
                if otables:
                    k = tier_b._pick_key("table", f"{sid}:{article.identifier}:{article.name}")
                    t_raw.append((k, article))
            if smoke and len(m_raw) >= n_math and len(t_raw) >= n_table:
                break
            if scan_lim and scanned >= scan_lim:
                break

        m_raw.sort(key=lambda x: x[0])
        for _, article, stripped in m_raw[:n_math]:
            selected.append({
                "doc_id": f"wikimedia:math:{sid}:{article.identifier}",
                "dataset": "wikimedia",
                "subtask": "d2_math",
                "source_id": sid,
                "source_url": article.url,
                "psu_id": oracles_v5.canonicalize_wikipedia_psu_url(article.url),
                "html": stripped.html,
                "gold_tex": [f.gold_tex for f in stripped.gold],
            })
        t_raw.sort(key=lambda x: x[0])
        for _, article in t_raw[:n_table]:
            selected.append({
                "doc_id": f"wikimedia:table:{sid}:{article.identifier}",
                "dataset": "wikimedia",
                "subtask": "reltable_sql",
                "source_id": sid,
                "source_url": article.url,
                "psu_id": oracles_v5.canonicalize_wikipedia_psu_url(article.url),
                "html": article.html,
            })
    if not selected:
        raise RuntimeError(f"No Wikimedia D2/Table articles selected from {wiki_dir}")
    return selected


def _build_uniscript12_records(data_root: Path, pinned_root: Path, *, smoke: bool) -> list[dict[str, Any]]:
    uni_path = _locate_first([
        pinned_root / "uniscript12" / "uniscript12_wikipedia_html_qa_v5.jsonl.gz",
        data_root / "v5_pinned" / "uniscript12" / "uniscript12_wikipedia_html_qa_v5.jsonl.gz",
    ])
    if uni_path is None:
        raise RuntimeError(f"Pinned UniScript-12 corpus missing under {pinned_root}")

    rows = []
    seen_families: set[str] = set()
    with gzip.open(uni_path, "rt", encoding="utf-8") as fh:
        for idx, line in enumerate(fh):
            if not line.strip():
                continue
            rec = json.loads(line)
            sf = str(rec.get("script_family") or "")
            if smoke:
                if sf in seen_families:
                    continue
                seen_families.add(sf)
            rows.append({
                "doc_id": f"uniscript12:{rec.get('id', idx)}",
                "dataset": "uniscript12",
                "uni_path": str(uni_path),
                "line_index": idx,
                "script_family": sf,
                "source_url": str(rec.get("url") or "https://en.wikipedia.org/wiki/Unknown"),
            })
            if smoke and len(rows) >= 12:
                break
    if not smoke and len(rows) != 240:
        raise RuntimeError(f"UniScript-12 expected 240 rows, got {len(rows)}")
    return rows


def _discover_cc_warcs(data_root: Path, pinned_root: Path, *, smoke: bool) -> list[Path]:
    cc_root = _locate_first([
        pinned_root / "cc" / "crawl-data" / "CC-MAIN-2026-43" / "segments",
        data_root / "cc" / "crawl-data" / "CC-MAIN-2026-43" / "segments",
    ])
    warcs: list[Path] = sorted(cc_root.rglob("*.warc.gz")) if cc_root is not None else []
    if not smoke and len(warcs) != 15:
        raise RuntimeError(
            f"Expected 15 Common Crawl WARC segments under {data_root}/cc or {pinned_root}/cc, found {len(warcs)}"
        )
    if smoke and not warcs:
        diag = pinned_root / "crawldiagnostics" / "CC-MAIN-20261005105623-20261005135623-00159.warc.gz"
        if diag.is_file():
            warcs = [diag]
    if not warcs:
        raise RuntimeError(f"No CC WARC segments found under {data_root} / {pinned_root}")
    return warcs[:1] if smoke else warcs


def _build_cc_warc_records(
    data_root: Path,
    pinned_root: Path,
    *,
    smoke: bool,
    max_pages_per_warc: int,
) -> list[dict[str, Any]]:
    warcs = _discover_cc_warcs(data_root, pinned_root, smoke=smoke)
    resolver = _make_psu_resolver(pinned_root)
    records: list[dict[str, Any]] = []
    for seg_idx, wp in enumerate(warcs):
        picked = 0
        for _, pg in warc_ingest.iter_pages(wp):
            if pg.status == "OK" and pg.transcoded is not None:
                records.append({
                    "doc_id": f"cc_warc:{wp.name}:{pg.offset}",
                    "dataset": "cc_warc",
                    "warc_path": str(wp),
                    "segment_index": seg_idx,
                    "offset": int(pg.offset),
                    "source_url": pg.target_uri or "https://cc.invalid/",
                    "psu_id": resolver.etld_plus_one(pg.target_uri or "https://cc.invalid/"),
                    "codec": pg.transcoded.codec,
                    "utf8_bytes": int(pg.transcoded.utf8_bytes),
                })
                picked += 1
                if picked >= max_pages_per_warc:
                    break
    if not records:
        raise RuntimeError(f"Failed to sample any HTML-200 pages from CC WARCs: {warcs[:2]}")
    return records


def _build_non_utf8_records(data_root: Path, pinned_root: Path, *, smoke: bool) -> list[dict[str, Any]]:
    """Harvest genuine non-UTF-8 HTML-200 pages from pinned WARCs (never synthetic mocks)."""
    candidates: list[Path] = []
    cc_root = _locate_first([
        pinned_root / "cc" / "crawl-data" / "CC-MAIN-2026-43" / "segments",
        data_root / "cc" / "crawl-data" / "CC-MAIN-2026-43" / "segments",
    ])
    if cc_root is not None:
        candidates.extend(sorted(cc_root.rglob("*.warc.gz")))
    diag_dir = pinned_root / "crawldiagnostics"
    if diag_dir.is_dir():
        candidates.extend(sorted(diag_dir.glob("*.warc.gz")))

    if not candidates:
        raise RuntimeError(f"No WARC files available to harvest non-UTF-8 transcoding corpus under {data_root} / {pinned_root}")

    resolver = _make_psu_resolver(pinned_root)
    limit = 3 if smoke else 64
    scan_budget_per_warc = 250 if smoke else 1200
    records: list[dict[str, Any]] = []

    for wp in candidates[: (2 if smoke else len(candidates))]:
        seen = 0
        for _, pg in warc_ingest.iter_pages(wp):
            seen += 1
            if pg.status == "OK" and pg.transcoded is not None and pg.transcoded.codec != "utf-8":
                records.append({
                    "doc_id": f"non_utf8:{wp.name}:{pg.offset}",
                    "dataset": "non_utf8",
                    "warc_path": str(wp),
                    "offset": int(pg.offset),
                    "source_url": pg.target_uri or "https://nonutf8.invalid/",
                    "psu_id": resolver.etld_plus_one(pg.target_uri or "https://nonutf8.invalid/"),
                    "codec": pg.transcoded.codec,
                    "decision": pg.transcoded.decision,
                    "decode_errors": int(pg.transcoded.decode_errors),
                })
                if len(records) >= limit:
                    break
            if seen >= scan_budget_per_warc:
                break
        if len(records) >= limit:
            break

    if not records:
        raise RuntimeError(f"No non-UTF-8 HTML-200 pages discovered across scanned WARCs ({candidates[:2]}).")
    return records


def _build_pathological_4mib_records(data_root: Path, pinned_root: Path, *, smoke: bool) -> list[dict[str, Any]]:
    pills_dir = _locate_first([
        pinned_root / "poison_pills",
        data_root / "v5_pinned" / "poison_pills",
    ])
    if pills_dir is None:
        raise RuntimeError(f"Pinned poison_pills directory missing under {pinned_root} / {data_root}")

    eddy = pills_dir / "eddy_county_new_mexico_response_544318512.html"
    mini = pills_dir / "minimized_non_main_linked_table_4096rows.html"
    if not eddy.is_file() or not mini.is_file():
        raise RuntimeError(f"Required pinned poison pill HTML files missing in {pills_dir}")

    resolver = _make_psu_resolver(pinned_root)
    records: list[dict[str, Any]] = [
        {
            "doc_id": "pathological:minimized_4096rows",
            "dataset": "pathological_4mib",
            "kind": "pinned_poison_pill_4096rows",
            "html_path": str(mini),
            "repeat_for_4mib": False,
            "source_url": "https://wellwiki.org/wiki/Minimized_4096",
            "psu_id": resolver.etld_plus_one("https://wellwiki.org/wiki/Minimized_4096"),
        },
        {
            "doc_id": "pathological:eddy_county_gt_4mib_cap",
            "dataset": "pathological_4mib",
            "kind": "pinned_dom_doubled_gt_4mib_cap_probe",
            "html_path": str(eddy),
            "repeat_for_4mib": True,
            "source_url": "https://wellwiki.org/wiki/Eddy_County,_New_Mexico#oversize",
            "psu_id": resolver.etld_plus_one("https://wellwiki.org/wiki/Eddy_County,_New_Mexico"),
        },
    ]

    if not smoke:
        records.insert(
            0,
            {
                "doc_id": "pathological:eddy_county_nm_544318512",
                "dataset": "pathological_4mib",
                "kind": "pinned_poison_pill_3mib",
                "html_path": str(eddy),
                "repeat_for_4mib": False,
                "source_url": "https://wellwiki.org/wiki/Eddy_County,_New_Mexico",
                "psu_id": resolver.etld_plus_one("https://wellwiki.org/wiki/Eddy_County,_New_Mexico"),
            },
        )
        cc_root = _locate_first([
            pinned_root / "cc" / "crawl-data" / "CC-MAIN-2026-43" / "segments",
            data_root / "cc" / "crawl-data" / "CC-MAIN-2026-43" / "segments",
        ])
        if cc_root is not None:
            for wp in sorted(cc_root.rglob("*.warc.gz"))[:3]:
                seen = 0
                for _, pg in warc_ingest.iter_pages(wp, max_html_bytes=CORE_HTML_BYTES):
                    seen += 1
                    if pg.status == "OVERSIZE":
                        records.append({
                            "doc_id": f"pathological:warc_oversize:{wp.name}:{pg.offset}",
                            "dataset": "pathological_4mib",
                            "kind": "cc_warc_natural_oversize_gt_4mib",
                            "warc_path": str(wp),
                            "offset": int(pg.offset),
                            "source_url": pg.target_uri or "https://oversize.invalid/",
                            "psu_id": resolver.etld_plus_one(pg.target_uri or "https://oversize.invalid/"),
                        })
                        if len(records) >= 6:
                            break
                    if seen >= 500:
                        break
                if len(records) >= 6:
                    break
    return records


def build_all_dataset_records(
    datasets: Sequence[str],
    *,
    data_root: Path,
    pinned_root: Path,
    smoke: bool,
    max_cc_pages_per_warc: int,
    max_wikimedia_pages_per_source: int,
) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for ds in datasets:
        if ds == "wcxb":
            out[ds] = _build_wcxb_records(data_root, pinned_root, smoke=smoke)
        elif ds == "webmainbench":
            out[ds] = _build_webmainbench_records(data_root, pinned_root, smoke=smoke)
        elif ds == "nq":
            out[ds] = _build_nq_records(data_root, pinned_root, smoke=smoke)
        elif ds == "wikimedia":
            out[ds] = _select_wikimedia_records(
                data_root,
                pinned_root,
                smoke=smoke,
                max_per_source_kind=max_wikimedia_pages_per_source,
            )
        elif ds == "uniscript12":
            out[ds] = _build_uniscript12_records(data_root, pinned_root, smoke=smoke)
        elif ds == "cc_warc":
            out[ds] = _build_cc_warc_records(
                data_root,
                pinned_root,
                smoke=smoke,
                max_pages_per_warc=max_cc_pages_per_warc,
            )
        elif ds == "non_utf8":
            out[ds] = _build_non_utf8_records(data_root, pinned_root, smoke=smoke)
        elif ds == "pathological_4mib":
            out[ds] = _build_pathological_4mib_records(data_root, pinned_root, smoke=smoke)
        else:
            raise RuntimeError(f"Unknown dataset {ds!r}; valid choices: {', '.join(ALL_DATASETS)}")
    return out


# ---------------------------------------------------------------------------
# Shard Worker Execution (Pure Picklable Worker Entrypoint)
# ---------------------------------------------------------------------------

def _load_warc_page_at(warc_path: str, offset: int) -> warc_ingest.Page:
    member = warc_ingest.read_member_at(warc_path, int(offset))
    rec = warc_ingest.parse_warc_record(member)
    pg = warc_ingest.classify_record(rec, max_html_bytes=CORE_HTML_BYTES * 8)
    if pg is None:
        raise RuntimeError(f"WARC member at {warc_path}:{offset} is not a response record")
    return pg


def _read_jsonl_lines_by_index(path: str, indices: set[int]) -> dict[int, dict[str, Any]]:
    wanted = set(indices)
    found: dict[int, dict[str, Any]] = {}
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as fh:
        for idx, line in enumerate(fh):
            if idx in wanted and line.strip():
                found[idx] = json.loads(line)
                if len(found) == len(wanted):
                    break
    return found


def _evaluate_shard_worker(task: dict[str, Any]) -> dict[str, Any]:
    os.environ["VECLIB_MAXIMUM_THREADS"] = "1"
    os.environ["OMP_NUM_THREADS"] = "1"
    if task.get("tiktoken_cache_dir"):
        os.environ["TIKTOKEN_CACHE_DIR"] = str(task["tiktoken_cache_dir"])

    shard_id = str(task["shard_id"])
    dataset = str(task["dataset"])
    contender = str(task["contender"])
    pinned_root = Path(task["pinned_root"])
    core_probe_bin = Path(task["core_probe_bin"]) if task.get("core_probe_bin") else None
    records: list[dict[str, Any]] = list(task["records"])
    ckpt_dir = Path(task["ckpt_dir"])

    t_start = time.perf_counter()
    psu_resolver = _make_psu_resolver(pinned_root)
    main_eval = oracles_v5.MainHTMLEvaluator(ngram=5)
    rel_oracle = oracles_v5.RelTableSqlOracle()
    nq_oracle = oracles_v5.NqThreeTierCalibratedOracle()
    math_oracle: oracles_v5.MathThreeTierOracle | None = None

    wmb_cache: dict[str, dict[int, dict[str, Any]]] = {}
    nq_cache: dict[str, dict[int, dict[str, Any]]] = {}
    uni_cache: dict[str, dict[int, dict[str, Any]]] = {}

    if dataset == "webmainbench":
        by_file: dict[str, set[int]] = defaultdict(set)
        for r in records:
            by_file[r["wmb_path"]].add(int(r["line_index"]))
        for fp, idxs in by_file.items():
            wmb_cache[fp] = _read_jsonl_lines_by_index(fp, idxs)
    elif dataset == "nq":
        by_file = defaultdict(set)
        for r in records:
            by_file[r["nq_path"]].add(int(r["line_index"]))
        for fp, idxs in by_file.items():
            nq_cache[fp] = _read_jsonl_lines_by_index(fp, idxs)
    elif dataset == "uniscript12":
        by_file = defaultdict(set)
        for r in records:
            by_file[r["uni_path"]].add(int(r["line_index"]))
        for fp, idxs in by_file.items():
            uni_cache[fp] = _read_jsonl_lines_by_index(fp, idxs)

    scored_rows: list[dict[str, Any]] = []
    try:
        for rec in records:
            doc_id = str(rec["doc_id"])
            src_url = str(rec.get("source_url") or "")

            if dataset == "wcxb":
                html_str = _read_text_maybe_gz(Path(rec["html_path"]))
                gt_obj = json.loads(Path(rec["ground_truth_path"]).read_text(encoding="utf-8"))
                gt_body = gt_obj.get("ground_truth") or {}
                gold_text = str(gt_body.get("main_content") or "")
                with_snips = gt_body.get("with") or []
                without_snips = gt_body.get("without") or []
                if isinstance(with_snips, str):
                    with_snips = [with_snips] if with_snips.strip() else []
                if isinstance(without_snips, str):
                    without_snips = [without_snips] if without_snips.strip() else []

                ir, state, err, wall_ms = run_contender(
                    contender, html_str, doc_id=doc_id, source_url=src_url, core_probe_bin=core_probe_bin
                )
                pred_text = ir.render_plain_text()
                m_res = main_eval.evaluate(pred_text, gold_text)
                autuc = causal_v5.compute_autuc_o200k(pred_text, gold_text)
                norm_pred = " ".join(pred_text.casefold().split())
                with_hits = sum(1 for s in with_snips if isinstance(s, str) and " ".join(s.casefold().split()) in norm_pred)
                without_clean = sum(1 for s in without_snips if isinstance(s, str) and " ".join(s.casefold().split()) not in norm_pred)
                scored_rows.append({
                    "doc_id": doc_id,
                    "dataset": dataset,
                    "contender": contender,
                    "split": rec["split"],
                    "psu_id": rec["psu_id"],
                    "is_unseen_domain_psu": rec["is_unseen_domain_psu"],
                    "state": state,
                    "error": err,
                    "wall_ms": wall_ms,
                    "has_gold": bool(gold_text.strip()),
                    "uax29_f1": m_res["uax29_f1"],
                    "rouge5_f1": m_res["rouge5_f1"],
                    "rouge_l_f1": m_res["rouge_l_f1"],
                    "autuc_token": autuc.autuc_token,
                    "autuc_byte": autuc.autuc_byte,
                    "with_rate": (with_hits / float(len(with_snips))) if with_snips else None,
                    "without_rate": (without_clean / float(len(without_snips))) if without_snips else None,
                })

            elif dataset == "webmainbench":
                raw_row = wmb_cache[rec["wmb_path"]][int(rec["line_index"])]
                clean_html = stage_ir_v5.sanitize_webmainbench_html(raw_row.get("html") or "")
                gold_text = str(raw_row.get("groundtruth_content") or "")
                ir, state, err, wall_ms = run_contender(
                    contender, clean_html, doc_id=doc_id, source_url=src_url, core_probe_bin=core_probe_bin
                )
                pred_text = ir.render_plain_text()
                m_res = main_eval.evaluate(pred_text, gold_text)
                autuc = causal_v5.compute_autuc_o200k(pred_text, gold_text)
                scored_rows.append({
                    "doc_id": doc_id,
                    "dataset": dataset,
                    "contender": contender,
                    "psu_id": psu_resolver.etld_plus_one(src_url or "https://wmb.invalid/"),
                    "state": state,
                    "error": err,
                    "wall_ms": wall_ms,
                    "uax29_f1": m_res["uax29_f1"],
                    "rouge5_f1": m_res["rouge5_f1"],
                    "rouge_l_f1": m_res["rouge_l_f1"],
                    "autuc_token": autuc.autuc_token,
                    "autuc_byte": autuc.autuc_byte,
                })

            elif dataset == "nq":
                raw_row = nq_cache[rec["nq_path"]][int(rec["line_index"])]
                html_str = str(raw_row.get("html") or "")
                query = str(raw_row.get("question") or "")
                ir, state, err, wall_ms = run_contender(
                    contender, html_str, doc_id=doc_id, source_url=src_url, core_probe_bin=core_probe_bin, query=query
                )
                nq_res = nq_oracle.evaluate_row(raw_row, ir)
                scored_rows.append({
                    "doc_id": doc_id,
                    "dataset": dataset,
                    "contender": contender,
                    "psu_id": nq_res["psu_id"],
                    "state": state,
                    "error": err,
                    "wall_ms": wall_ms,
                    "is_answerable": nq_res["is_answerable"],
                    "has_short_answer": nq_res["has_short_answer"],
                    "tier1_long_hit_at_5": nq_res["tier1_long_hit_at_5"],
                    "tier2_subblock_hit_at_5": nq_res["tier2_subblock_hit_at_5"],
                    "tier3_short_f1_at_5": nq_res["tier3_short_f1_at_5"],
                    "calibration_features": list(nq_res["calibration_features"]),
                })

            elif dataset == "wikimedia":
                html_str = str(rec["html"])
                subtask = str(rec["subtask"])
                ir, state, err, wall_ms = run_contender(
                    contender,
                    html_str,
                    doc_id=doc_id,
                    source_url=src_url,
                    core_probe_bin=core_probe_bin,
                    extract_tables=(subtask == "reltable_sql"),
                )
                row_out: dict[str, Any] = {
                    "doc_id": doc_id,
                    "dataset": dataset,
                    "subtask": subtask,
                    "contender": contender,
                    "psu_id": rec["psu_id"],
                    "state": state,
                    "error": err,
                    "wall_ms": wall_ms,
                }
                if subtask == "d2_math":
                    if math_oracle is None:
                        math_oracle = oracles_v5.MathThreeTierOracle(sympy_timeout_ms=250.0)
                    gold_tex_list = list(rec.get("gold_tex") or [])
                    cand_formulas = [b.tex_or_mathml for b in ir.blocks if isinstance(b, stage_ir_v5.Formula)]
                    if not cand_formulas:
                        for b in ir.blocks:
                            for fm in stage_ir_v5._extract_inline_formulas_from_text(getattr(b, "text", ""), ()):
                                cand_formulas.append(fm.tex_or_mathml)
                    t1_hits = 0
                    t2_sims: list[float] = []
                    t3_hits = 0
                    for gtex in gold_tex_list:
                        best_t1 = False
                        best_t2 = 0.0
                        best_t3 = False
                        for cf in cand_formulas[:32]:
                            t1 = math_oracle.evaluate_tier1_syntax(cf)
                            if t1.get("tier1_valid"):
                                best_t1 = True
                            t2 = math_oracle.evaluate_tier2_canonical_ast(cf, gtex)
                            best_t2 = max(best_t2, float(t2.get("tier2_ast_similarity") or 0.0))
                            t3 = math_oracle.evaluate_tier3_sympy_halton(cf, gtex)
                            if t3.get("equivalent") or t3.get("tier3_equivalent"):
                                best_t3 = True
                                break
                        if best_t1:
                            t1_hits += 1
                        t2_sims.append(best_t2)
                        if best_t3:
                            t3_hits += 1
                    n_g = max(1, len(gold_tex_list))
                    row_out.update({
                        "gold_formulas": len(gold_tex_list),
                        "cand_formulas": len(cand_formulas),
                        "tier1_valid_rate": t1_hits / float(n_g),
                        "tier2_ast_sim": float(np.mean(t2_sims)) if t2_sims else 0.0,
                        "tier3_equiv_rate": t3_hits / float(n_g),
                    })
                else:
                    ref_tables = rel_oracle.extract_tables_from_html(html_str, filter_presentation=True)
                    cand_tables = [b for b in ir.blocks if isinstance(b, stage_ir_v5.Table)]
                    grits = rel_oracle.match_tables_bipartite(cand_tables, ref_tables)
                    sql_acc: float | None = None
                    if ref_tables:
                        matched = grits.get("matched_pairs") or []
                        if matched:
                            accs = [
                                float(
                                    rel_oracle.evaluate_q1_q6_archetypes(
                                        cand_tables[int(pair["cand_idx"])],
                                        ref_tables[int(pair["ref_idx"])],
                                    ).get("exec_accuracy", 0.0)
                                )
                                for pair in matched
                            ]
                            sql_acc = sum(accs) / float(len(ref_tables))
                        else:
                            sql_acc = 0.0
                    row_out.update({
                        "ref_table_count": len(ref_tables),
                        "cand_table_count": len(cand_tables),
                        "mean_grits_top": float(grits["mean_grits_top"]),
                        "mean_grits_con": float(grits["mean_grits_con"]),
                        "mean_teds": float(grits["mean_teds"]),
                        "sql_q1_q6_exec_accuracy": sql_acc,
                    })
                scored_rows.append(row_out)

            elif dataset == "uniscript12":
                raw_row = uni_cache[rec["uni_path"]][int(rec["line_index"])]
                html_str = str(raw_row.get("html") or "")
                gold_passage = str(raw_row.get("gold_passage") or "")
                query = raw_row.get("query") or ""
                ir, state, err, wall_ms = run_contender(
                    contender,
                    html_str,
                    doc_id=doc_id,
                    source_url=src_url,
                    core_probe_bin=core_probe_bin,
                    query=str(query),
                )
                full_text = ir.render_plain_text()
                f1_info = oracles_v5.compute_untruncated_uax29_f1(full_text, gold_passage)
                ranked = stage_ir_v5.score_stage_ir_bm25f(ir, query, tokenizer=oracles_v5.tokenize_uniscript_uax29)
                gold_toks = Counter(oracles_v5.tokenize_uniscript_uax29(gold_passage))
                gold_total = max(1, sum(gold_toks.values()))
                best_rank_hit: int | None = None
                for rank_idx, (_, _, blk_text) in enumerate(ranked[:10]):
                    btoks = Counter(oracles_v5.tokenize_uniscript_uax29(blk_text))
                    ov = sum(min(gold_toks[k], btoks[k]) for k in (gold_toks.keys() & btoks.keys()))
                    if (ov / float(gold_total)) >= 0.45 or (gold_passage[:40] and gold_passage[:40] in blk_text):
                        best_rank_hit = rank_idx
                        break
                ndcg10 = (1.0 / math.log2(best_rank_hit + 2.0)) if best_rank_hit is not None else 0.0
                rec5 = 1.0 if (best_rank_hit is not None and best_rank_hit < 5) else 0.0
                scored_rows.append({
                    "doc_id": doc_id,
                    "dataset": dataset,
                    "contender": contender,
                    "script_family": rec["script_family"],
                    "psu_id": oracles_v5.canonicalize_wikipedia_psu_url(src_url),
                    "state": state,
                    "error": err,
                    "wall_ms": wall_ms,
                    "uax29_f1": f1_info["f1"],
                    "gold_recall": f1_info["recall"],
                    "ndcg_at_10": ndcg10,
                    "recall_at_5": rec5,
                })

            elif dataset == "cc_warc":
                pg = _load_warc_page_at(rec["warc_path"], int(rec["offset"]))
                html_str = pg.transcoded.text if pg.transcoded is not None else ""
                ir, state, err, wall_ms = run_contender(
                    contender, html_str, doc_id=doc_id, source_url=src_url, core_probe_bin=core_probe_bin
                )
                txt = ir.render_plain_text()
                scored_rows.append({
                    "doc_id": doc_id,
                    "dataset": dataset,
                    "contender": contender,
                    "psu_id": rec["psu_id"],
                    "codec": rec["codec"],
                    "state": state,
                    "error": err,
                    "wall_ms": wall_ms,
                    "block_count": len(ir.blocks),
                    "non_empty": bool(txt.strip()),
                    "char_len": len(txt),
                })

            elif dataset == "non_utf8":
                pg = _load_warc_page_at(rec["warc_path"], int(rec["offset"]))
                tr = pg.transcoded
                if tr is None:
                    raise RuntimeError(f"Missing transcoded payload for non_utf8 record {doc_id}")
                ir, state, err, wall_ms = run_contender(
                    contender, tr.text, doc_id=doc_id, source_url=src_url, core_probe_bin=core_probe_bin
                )
                txt = ir.render_plain_text()
                repl_count = txt.count("\ufffd")
                scored_rows.append({
                    "doc_id": doc_id,
                    "dataset": dataset,
                    "contender": contender,
                    "psu_id": rec["psu_id"],
                    "codec": tr.codec,
                    "transcode_decision": tr.decision,
                    "decode_errors": int(tr.decode_errors),
                    "state": state,
                    "error": err,
                    "wall_ms": wall_ms,
                    "non_empty": bool(txt.strip()),
                    "replacement_char_count": repl_count,
                })

            elif dataset == "pathological_4mib":
                if rec.get("html_path"):
                    raw_html = Path(rec["html_path"]).read_text(encoding="utf-8", errors="replace")
                    if rec.get("repeat_for_4mib"):
                        while len(raw_html.encode("utf-8")) <= CORE_HTML_BYTES + 4096:
                            raw_html = raw_html + "\n" + raw_html
                else:
                    pg = _load_warc_page_at(rec["warc_path"], int(rec["offset"]))
                    raw_html = pg.transcoded.text if pg.transcoded is not None else ""

                html_bytes = len(raw_html.encode("utf-8", errors="replace"))
                ir, state, err, wall_ms = run_contender(
                    contender,
                    raw_html,
                    doc_id=doc_id,
                    source_url=src_url,
                    core_probe_bin=core_probe_bin,
                    timeout=30.0,
                )
                scored_rows.append({
                    "doc_id": doc_id,
                    "dataset": dataset,
                    "contender": contender,
                    "kind": rec["kind"],
                    "psu_id": rec["psu_id"],
                    "html_bytes": html_bytes,
                    "exceeds_4mib": html_bytes > CORE_HTML_BYTES,
                    "state": state,
                    "error": err,
                    "wall_ms": wall_ms,
                    "block_count": len(ir.blocks),
                })

    finally:
        if math_oracle is not None:
            math_oracle.close()

    rows_payload = "".join(
        json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n"
        for row in scored_rows
    ).encode("utf-8")
    rows_sha256 = hashlib.sha256(rows_payload).hexdigest()

    rows_file = ckpt_dir / f"{shard_id}.rows.jsonl.gz"
    _atomic_write_bytes(rows_file, gzip.compress(rows_payload))

    meta_obj = {
        "schema": "athena-track-b-shard-v5/1",
        "shard_id": shard_id,
        "dataset": dataset,
        "contender": contender,
        "shard_index": int(task["shard_index"]),
        "total_shards": int(task["total_shards"]),
        "row_count": len(scored_rows),
        "rows_sha256": rows_sha256,
        "elapsed_s": round(time.perf_counter() - t_start, 4),
    }
    meta_file = ckpt_dir / f"{shard_id}.meta.json"
    _atomic_write_json(meta_file, meta_obj)
    return meta_obj


def _load_valid_checkpoint(ckpt_dir: Path, shard: ShardSpec) -> dict[str, Any] | None:
    meta_file = ckpt_dir / f"{shard.shard_id}.meta.json"
    rows_file = ckpt_dir / f"{shard.shard_id}.rows.jsonl.gz"
    if not meta_file.is_file() or not rows_file.is_file():
        return None
    try:
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
        if meta.get("schema") != "athena-track-b-shard-v5/1":
            return None
        if meta.get("shard_id") != shard.shard_id or meta.get("dataset") != shard.dataset or meta.get("contender") != shard.contender:
            return None
        with gzip.open(rows_file, "rb") as fh:
            raw = fh.read()
        if hashlib.sha256(raw).hexdigest() != meta.get("rows_sha256"):
            return None
        return meta
    except Exception:
        return None


def _read_checkpoint_rows(ckpt_dir: Path, shard_id: str) -> list[dict[str, Any]]:
    rows_file = ckpt_dir / f"{shard_id}.rows.jsonl.gz"
    rows: list[dict[str, Any]] = []
    with gzip.open(rows_file, "rt", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _mean_or_none(vals: Sequence[float | None]) -> float | None:
    clean = [float(v) for v in vals if v is not None and math.isfinite(float(v))]
    return (sum(clean) / float(len(clean))) if clean else None


def aggregate_track_b_results(all_rows: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Deterministically summarize all scored rows per dataset and contender."""
    grouped: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for r in all_rows:
        grouped[str(r["dataset"])][str(r["contender"])].append(r)

    summary_by_dataset: dict[str, dict[str, Any]] = {}
    nq_oracle = oracles_v5.NqThreeTierCalibratedOracle()

    for ds in sorted(grouped):
        ds_summary: dict[str, Any] = {}
        for cid in sorted(grouped[ds]):
            rows = sorted(grouped[ds][cid], key=lambda item: str(item["doc_id"]))
            states = dict(sorted(Counter(str(r["state"]) for r in rows).items()))
            entry: dict[str, Any] = {"pages": len(rows), "states": states}

            if ds == "wcxb":
                for sp in ("dev", "test"):
                    sub = [r for r in rows if r.get("split") == sp and r.get("has_gold")]
                    entry[f"{sp}_uax29_f1"] = _mean_or_none([r.get("uax29_f1") for r in sub])
                    entry[f"{sp}_autuc_token"] = _mean_or_none([r.get("autuc_token") for r in sub])
                    entry[f"{sp}_autuc_byte"] = _mean_or_none([r.get("autuc_byte") for r in sub])
                    entry[f"{sp}_with_rate"] = _mean_or_none([r.get("with_rate") for r in sub])
                    entry[f"{sp}_without_rate"] = _mean_or_none([r.get("without_rate") for r in sub])
                unseen = [r for r in rows if r.get("split") == "test" and r.get("is_unseen_domain_psu") and r.get("has_gold")]
                entry["test_unseen_domain_uax29_f1"] = _mean_or_none([r.get("uax29_f1") for r in unseen])

            elif ds == "webmainbench":
                entry["uax29_f1"] = _mean_or_none([r.get("uax29_f1") for r in rows])
                entry["rouge5_f1"] = _mean_or_none([r.get("rouge5_f1") for r in rows])
                entry["rouge_l_f1"] = _mean_or_none([r.get("rouge_l_f1") for r in rows])
                entry["autuc_token"] = _mean_or_none([r.get("autuc_token") for r in rows])
                entry["autuc_byte"] = _mean_or_none([r.get("autuc_byte") for r in rows])

            elif ds == "nq":
                ans = [r for r in rows if r.get("is_answerable")]
                short_ans = [r for r in ans if r.get("has_short_answer")]
                entry["answerable_pages"] = len(ans)
                entry["tier1_long_hit_at_5"] = _mean_or_none([r.get("tier1_long_hit_at_5") for r in ans])
                entry["tier2_subblock_hit_at_5"] = _mean_or_none([r.get("tier2_subblock_hit_at_5") for r in ans])
                entry["tier3_short_f1_at_5"] = _mean_or_none([r.get("tier3_short_f1_at_5") for r in short_ans])
                cal_rows = [
                    {
                        "psu_id": r["psu_id"],
                        "is_answerable": r["is_answerable"],
                        "calibration_features": r["calibration_features"],
                    }
                    for r in rows
                ]
                has_pos = any(r["is_answerable"] for r in cal_rows)
                has_neg = any(not r["is_answerable"] for r in cal_rows)
                if len(cal_rows) >= 5 and has_pos and has_neg and len({r["psu_id"] for r in cal_rows}) >= 2:
                    cal = nq_oracle.evaluate_oof_unanswerable_calibration(cal_rows)
                    entry["oof_auroc"] = cal.get("auroc")
                    entry["oof_auprc"] = cal.get("auprc")
                    entry["oof_ece"] = cal.get("oof_ece")
                    entry["psu_leak_count"] = cal.get("psu_leak_count")

            elif ds == "wikimedia":
                m_rows = [r for r in rows if r.get("subtask") == "d2_math"]
                t_rows = [r for r in rows if r.get("subtask") == "reltable_sql"]
                entry["math_pages"] = len(m_rows)
                entry["d2_tier1_valid_rate"] = _mean_or_none([r.get("tier1_valid_rate") for r in m_rows])
                entry["d2_tier2_ast_sim"] = _mean_or_none([r.get("tier2_ast_sim") for r in m_rows])
                entry["d2_tier3_equiv_rate"] = _mean_or_none([r.get("tier3_equiv_rate") for r in m_rows])
                entry["table_pages"] = len(t_rows)
                entry["table_mean_grits_top"] = _mean_or_none([r.get("mean_grits_top") for r in t_rows])
                entry["table_mean_grits_con"] = _mean_or_none([r.get("mean_grits_con") for r in t_rows])
                entry["table_mean_teds"] = _mean_or_none([r.get("mean_teds") for r in t_rows])
                entry["table_sql_q1_q6_exec_accuracy"] = _mean_or_none([r.get("sql_q1_q6_exec_accuracy") for r in t_rows])

            elif ds == "uniscript12":
                by_sf: dict[str, list[dict[str, Any]]] = defaultdict(list)
                for r in rows:
                    by_sf[str(r.get("script_family") or "")].append(r)
                per_sf_rec5 = {sf: _mean_or_none([x.get("recall_at_5") for x in sub]) or 0.0 for sf, sub in by_sf.items()}
                per_sf_ndcg = {sf: _mean_or_none([x.get("ndcg_at_10") for x in sub]) or 0.0 for sf, sub in by_sf.items()}
                entry["script_families_covered"] = len(by_sf)
                entry["macro_mean_ndcg_at_10"] = float(sum(per_sf_ndcg.values()) / float(max(1, len(per_sf_ndcg))))
                entry["macro_mean_recall_at_5"] = float(sum(per_sf_rec5.values()) / float(max(1, len(per_sf_rec5))))
                entry["minimax_worst_script_recall_at_5"] = float(min(per_sf_rec5.values())) if per_sf_rec5 else 0.0
                entry["mean_uax29_f1"] = _mean_or_none([r.get("uax29_f1") for r in rows])

            elif ds == "cc_warc":
                entry["non_empty_rate"] = _mean_or_none([1.0 if r.get("non_empty") else 0.0 for r in rows])
                entry["mean_block_count"] = _mean_or_none([r.get("block_count") for r in rows])
                entry["codecs_observed"] = sorted({str(r.get("codec") or "") for r in rows})

            elif ds == "non_utf8":
                entry["zero_decode_error_rate"] = _mean_or_none([1.0 if int(r.get("decode_errors") or 0) == 0 else 0.0 for r in rows])
                entry["non_empty_rate"] = _mean_or_none([1.0 if r.get("non_empty") else 0.0 for r in rows])
                entry["mean_replacement_chars"] = _mean_or_none([r.get("replacement_char_count") for r in rows])
                entry["codecs_observed"] = sorted({str(r.get("codec") or "") for r in rows})

            elif ds == "pathological_4mib":
                oversize = [r for r in rows if r.get("exceeds_4mib")]
                admitted = [r for r in rows if not r.get("exceeds_4mib")]
                entry["oversize_cap_enforced_rate"] = _mean_or_none(
                    [1.0 if r.get("state") == "NOT_ADMITTED_HTML_CAP" else 0.0 for r in oversize]
                )
                entry["oversize_safe_outcome_rate"] = _mean_or_none(
                    [1.0 if r.get("state") in ("NOT_ADMITTED_HTML_CAP", "OK") else 0.0 for r in oversize]
                )
                entry["admitted_ok_rate"] = _mean_or_none(
                    [1.0 if r.get("state") == "OK" else 0.0 for r in admitted]
                )

            ds_summary[cid] = entry
        summary_by_dataset[ds] = ds_summary
    return summary_by_dataset


def _parse_csv_or_list(values: Sequence[str] | None, default: list[str]) -> list[str]:
    if not values:
        return list(default)
    out: list[str] = []
    for item in values:
        for part in str(item).split(","):
            s = part.strip()
            if s:
                out.append(s)
    return out or list(default)


def build_shards(
    dataset_records: dict[str, list[dict[str, Any]]],
    contenders: Sequence[str],
    *,
    shard_size: int,
) -> list[ShardSpec]:
    shards: list[ShardSpec] = []
    step = max(1, int(shard_size))
    for ds in sorted(dataset_records):
        recs = dataset_records[ds]
        chunks = [recs[i : i + step] for i in range(0, len(recs), step)] or [[]]
        n_shards = len(chunks)
        for cid in contenders:
            for s_idx, chunk in enumerate(chunks):
                if not chunk:
                    continue
                shard_id = f"{ds}__{cid.replace(':', '_')}__s{s_idx:04d}of{n_shards:04d}"
                shards.append(
                    ShardSpec(
                        shard_id=shard_id,
                        dataset=ds,
                        contender=cid,
                        shard_index=s_idx,
                        total_shards=n_shards,
                        records=tuple(chunk),
                    )
                )
    return shards


def run_track_b_evaluation(argv: Sequence[str] | None = None) -> dict[str, Any]:
    parser = argparse.ArgumentParser(description="Run Track B full or smoke evaluation across v5 pinned corpora.")
    parser.add_argument("--workers", type=int, default=1, help="Number of worker processes.")
    parser.add_argument("--resume", action="store_true", help="Resume from valid atomic shard checkpoints in --output-dir.")
    parser.add_argument("--smoke", action="store_true", help="Run miniature real end-to-end subset over staged corpora.")
    parser.add_argument("--output-dir", type=Path, default=None, help="Output & checkpoint directory.")
    parser.add_argument("--contenders", nargs="+", default=None, help="Contender IDs (or 'auto').")
    parser.add_argument("--datasets", nargs="+", default=None, help="Datasets (or 'all').")
    parser.add_argument("--pinned-root", type=Path, default=None, help="Override pinned corpora root.")
    parser.add_argument("--data-root", type=Path, default=None, help="Override dataset root.")
    parser.add_argument("--core-probe-bin", type=Path, default=None, help="Override core_probe binary path.")
    parser.add_argument("--shard-size", type=int, default=None, help="Records per shard checkpoint.")
    parser.add_argument("--max-cc-pages-per-warc", type=int, default=None, help="Max HTML-200 pages sampled per CC WARC.")
    parser.add_argument("--max-wikimedia-pages-per-source", type=int, default=80, help="Balanced math+table pages per Wikimedia dump.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    pinned_root, data_root = resolve_pinned_and_data_roots(args.pinned_root, args.data_root)
    if args.output_dir is not None:
        output_dir = Path(args.output_dir).expanduser()
    elif args.smoke:
        output_dir = Path("/tmp/athena_track_b_v5_smoke")
    else:
        output_dir = data_root / "reports" / "track_b_full_eval_v5"
    output_dir.mkdir(parents=True, exist_ok=True)
    ckpt_dir = output_dir / "checkpoints"
    ckpt_dir.mkdir(parents=True, exist_ok=True)

    req_contenders = _parse_csv_or_list(args.contenders, ["auto"])
    req_datasets = _parse_csv_or_list(args.datasets, ["all"])
    datasets = list(ALL_DATASETS) if req_datasets == ["all"] else req_datasets
    for ds in datasets:
        if ds not in ALL_DATASETS:
            raise RuntimeError(f"Unknown dataset {ds!r}; valid: {', '.join(ALL_DATASETS)}")

    contenders, contender_versions = inspect_contender_registry(
        req_contenders,
        data_root=data_root,
        pinned_root=pinned_root,
        explicit_core_probe=args.core_probe_bin,
    )
    core_probe_bin = resolve_core_probe_bin(data_root, pinned_root, args.core_probe_bin)

    shard_size = int(args.shard_size) if args.shard_size is not None else (2 if args.smoke else 64)
    max_cc_pages = int(args.max_cc_pages_per_warc) if args.max_cc_pages_per_warc is not None else (2 if args.smoke else 16)

    dataset_records = build_all_dataset_records(
        datasets,
        data_root=data_root,
        pinned_root=pinned_root,
        smoke=bool(args.smoke),
        max_cc_pages_per_warc=max_cc_pages,
        max_wikimedia_pages_per_source=int(args.max_wikimedia_pages_per_source),
    )

    shards = build_shards(dataset_records, contenders, shard_size=shard_size)
    manifest_obj = {
        "schema": "athena-track-b-run-manifest-v5/1",
        "smoke": bool(args.smoke),
        "pinned_root": str(pinned_root),
        "data_root": str(data_root),
        "datasets": datasets,
        "dataset_record_counts": {k: len(v) for k, v in dataset_records.items()},
        "contenders": contenders,
        "contender_versions": contender_versions,
        "shard_size": shard_size,
        "total_shards": len(shards),
    }
    _atomic_write_json(output_dir / "run_manifest.json", manifest_obj)

    pending_shards: list[ShardSpec] = []
    resumed_shards: list[dict[str, Any]] = []
    for sh in shards:
        if args.resume:
            existing = _load_valid_checkpoint(ckpt_dir, sh)
            if existing is not None:
                resumed_shards.append(existing)
                continue
        pending_shards.append(sh)

    t0 = time.perf_counter()
    executed_shards: list[dict[str, Any]] = []
    tiktoken_dir = os.environ.get("TIKTOKEN_CACHE_DIR", str(pinned_root / "tiktoken_cache"))
    workers = max(1, int(args.workers))

    tasks = [
        {
            "shard_id": sh.shard_id,
            "dataset": sh.dataset,
            "contender": sh.contender,
            "shard_index": sh.shard_index,
            "total_shards": sh.total_shards,
            "records": list(sh.records),
            "ckpt_dir": str(ckpt_dir),
            "pinned_root": str(pinned_root),
            "core_probe_bin": str(core_probe_bin) if core_probe_bin is not None else None,
            "tiktoken_cache_dir": tiktoken_dir,
        }
        for sh in pending_shards
    ]

    if tasks:
        if workers == 1:
            for t in tasks:
                executed_shards.append(_evaluate_shard_worker(t))
        else:
            mp_ctx = multiprocessing.get_context("spawn")
            with ProcessPoolExecutor(max_workers=workers, mp_context=mp_ctx) as pool:
                futs = [pool.submit(_evaluate_shard_worker, t) for t in tasks]
                for fut in as_completed(futs):
                    executed_shards.append(fut.result())

    all_rows: list[dict[str, Any]] = []
    for sh in shards:
        all_rows.extend(_read_checkpoint_rows(ckpt_dir, sh.shard_id))

    dataset_summaries = aggregate_track_b_results(all_rows)
    det_payload = json.dumps(dataset_summaries, sort_keys=True, ensure_ascii=False).encode("utf-8")
    det_sha256 = hashlib.sha256(det_payload).hexdigest()

    summary = {
        "schema": "athena-track-b-summary-v5/1",
        "recorded_at": _utc_now_iso(),
        "smoke": bool(args.smoke),
        "resume": bool(args.resume),
        "workers": workers,
        "total_shards": len(shards),
        "resumed_shards": len(resumed_shards),
        "executed_shards": len(executed_shards),
        "total_scored_rows": len(all_rows),
        "elapsed_s": round(time.perf_counter() - t0, 3),
        "deterministic_digest_sha256": det_sha256,
        "contender_versions": contender_versions,
        "dataset_summaries": dataset_summaries,
    }
    _atomic_write_json(output_dir / "track_b_summary.json", summary)
    return summary


def main(argv: Sequence[str] | None = None) -> int:
    summary = run_track_b_evaluation(argv)
    print(
        f"Track B eval complete: shards={summary['total_shards']} "
        f"(executed={summary['executed_shards']}, resumed={summary['resumed_shards']}), "
        f"rows={summary['total_scored_rows']}, elapsed_s={summary['elapsed_s']}, "
        f"digest={summary['deterministic_digest_sha256'][:16]}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
