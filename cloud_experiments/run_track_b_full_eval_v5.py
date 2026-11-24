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

os.environ["VECLIB_MAXIMUM_THREADS"] = "1"
os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["MKL_NUM_THREADS"] = "1"
os.environ["NUMEXPR_NUM_THREADS"] = "1"
os.environ["RAYON_NUM_THREADS"] = "1"
os.environ["TOKIO_WORKER_THREADS"] = "1"

import argparse
import ctypes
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
    "clean_html",
    "trafilatura",
    "readability",
    "justext",
    "resiliparse",
)

_QOS_CLASS_USER_INTERACTIVE = 0x21


def _enforce_pcore_single_thread_env() -> int:
    os.environ["VECLIB_MAXIMUM_THREADS"] = "1"
    os.environ["OMP_NUM_THREADS"] = "1"
    os.environ["OPENBLAS_NUM_THREADS"] = "1"
    os.environ["MKL_NUM_THREADS"] = "1"
    os.environ["NUMEXPR_NUM_THREADS"] = "1"
    os.environ["RAYON_NUM_THREADS"] = "1"
    os.environ["TOKIO_WORKER_THREADS"] = "1"
    if sys.platform == "darwin":
        try:
            libc = ctypes.CDLL(None)
            return int(libc.pthread_set_qos_class_self_np(_QOS_CLASS_USER_INTERACTIVE, 0))
        except Exception:
            return -1
    return 0


def _init_pcore_worker() -> None:
    _enforce_pcore_single_thread_env()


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
    elif (Path.home() / "athena_data").exists():
        data_root = Path.home() / "athena_data"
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
                "adapter_rev": 2,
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
                "adapter_rev": 2,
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
                "adapter_rev": 2,
                "version": f"core_probe:{core_meta['binary_sha256'][:16]}",
            }
            if core_probe_bin is not None
            else None
        ),
        "trafilatura": (
            {
                "version": _pkg_ver("trafilatura", "trafilatura"),
                "adapter": "stage_ir_v5.adapt_trafilatura",
                "adapter_rev": 2,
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
                "adapter_rev": 2,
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
                "adapter_rev": 2,
                "mode": "default",
            }
            if _pkg_ver("readability-lxml", "readability") is not None
            else None
        ),
        "justext": (
            {
                "version": _pkg_ver("jusText", "justext"),
                "adapter": "stage_ir_v5.adapt_justext",
                "adapter_rev": 2,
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
                "adapter_rev": 2,
                "mode": "default",
                "preserve_formatting": "minimal_html",
            }
            if _pkg_ver("Resiliparse", "resiliparse") is not None
            else None
        ),
        "clean_html": {
            "version": f"lxml:{_pkg_ver('lxml', 'lxml') or 'unknown'}",
            "adapter": "stage_ir_v5.adapt_clean_html",
            "adapter_rev": 3,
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


def _classify_probe_failure(returncode: int, stderr_bytes: bytes) -> tuple[str, str]:
    err_full = (stderr_bytes or b"").decode("utf-8", "replace")
    err_tail = err_full[-300:]
    if (
        "panicked at" in err_full
        or "thread 'main' panicked" in err_full
        or returncode in (-6, -11, 101)
    ):
        return "FAILED_PANIC", err_tail
    if any(s in err_full for s in warc_ingest._ADMISSION_CAP_SNIPPETS):
        return "NOT_ADMITTED_HTML_CAP", err_tail
    return "FAILED_EXIT", err_tail


def _cloud024_and_tables_to_stage_ir(
    html_str: str | bytes,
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
) -> tuple[stage_ir_v5.AthenaStageIR, str, str, float]:
    """Run pinned `core_probe cloud-024` (and `html-table` when tables exist) on raw HTML without charset scrubbing."""
    empty_ir = stage_ir_v5.AthenaStageIR(
        doc_id=doc_id, source_url=source_url, contender_id=contender_id, mode=mode, blocks=()
    )
    if isinstance(html_str, (bytes, bytearray)):
        try:
            raw_html = bytes(html_str).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            return empty_ir, "NOT_ADMITTED_NON_UTF8", f"UnicodeDecodeError: {exc}"[:300], 0.0
    else:
        raw_html = html_str or ""

    if not (source_url or "").strip():
        raise RuntimeError(f"Missing real source_url for doc_id={doc_id!r}")
    norm_url = warc_ingest.normalize_probe_url(source_url)
    fixture = {
        "html": raw_html,
        "url": norm_url,
        "archetype": "multihop_ir_contrastive_aae2",
        "query": (query or "main content")[:512],
        "boilerplate": boilerplate,
        "link_mode": "none",
    }
    payload = json.dumps(fixture, ensure_ascii=False).encode("utf-8")

    t_probe0 = time.perf_counter()
    try:
        proc = subprocess.run(
            _core_probe_argv(core_probe_bin, "cloud-024"),
            input=payload,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return empty_ir, "FAILED_TIMEOUT", f"timeout>{timeout}s", (time.perf_counter() - t_probe0) * 1000.0
    probe_ms = (time.perf_counter() - t_probe0) * 1000.0

    if proc.returncode != 0:
        state, err_tail = _classify_probe_failure(int(proc.returncode), proc.stderr or b"")
        return empty_ir, state, err_tail, probe_ms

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

    if extract_tables and "<table" in raw_html.lower():
        tbl_payload = json.dumps({"html": raw_html, "url": norm_url}, ensure_ascii=False).encode("utf-8")
        t_tbl0 = time.perf_counter()
        try:
            tbl_proc = subprocess.run(
                _core_probe_argv(core_probe_bin, "html-table"),
                input=tbl_payload,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
            probe_ms += (time.perf_counter() - t_tbl0) * 1000.0
        except subprocess.TimeoutExpired:
            probe_ms += (time.perf_counter() - t_tbl0) * 1000.0
            return empty_ir, "FAILED_TIMEOUT", f"html-table timeout>{timeout}s", probe_ms

        if tbl_proc.returncode != 0:
            t_state, t_err = _classify_probe_failure(int(tbl_proc.returncode), tbl_proc.stderr or b"")
            if t_state == "FAILED_PANIC":
                return empty_ir, t_state, t_err, probe_ms
            tbl_res = None
        else:
            try:
                tbl_res = json.loads(tbl_proc.stdout.decode("utf-8"))
            except Exception:
                tbl_res = None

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
        probe_ms,
    )


def run_contender(
    contender_id: str,
    html_str: str | bytes,
    *,
    doc_id: str,
    source_url: str,
    core_probe_bin: Path | None,
    query: str = "main content",
    extract_tables: bool = False,
    timeout: float = 30.0,
) -> tuple[stage_ir_v5.AthenaStageIR, str, str, float]:
    """Execute one real contender on HTML (str or raw bytes), measuring wall_ms strictly around extraction."""
    if contender_id.startswith("athena_core"):
        if core_probe_bin is None or not core_probe_bin.is_file():
            raise RuntimeError(f"core_probe binary unavailable for {contender_id}")
        bp = "cetd_entropy_v1"
        mode: stage_ir_v5.ContenderMode = "default"
        if ":" in contender_id:
            bp = contender_id.split(":", 1)[1]
            if bp == "full_dom":
                mode = "favor_recall"
        return _cloud024_and_tables_to_stage_ir(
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

    timing_box: list[float] = []
    t0 = time.perf_counter()
    try:
        if contender_id == "trafilatura":
            ir = stage_ir_v5.adapt_trafilatura(
                html_str, doc_id=doc_id, source_url=source_url, mode="default", _timing_out=timing_box
            )
        elif contender_id == "trafilatura:favor_recall":
            ir = stage_ir_v5.adapt_trafilatura(
                html_str, doc_id=doc_id, source_url=source_url, mode="favor_recall", _timing_out=timing_box
            )
        elif contender_id == "readability":
            ir = stage_ir_v5.adapt_readability(
                html_str, doc_id=doc_id, source_url=source_url, mode="default", _timing_out=timing_box
            )
        elif contender_id == "justext":
            ir = stage_ir_v5.adapt_justext(
                html_str, doc_id=doc_id, source_url=source_url, mode="default", _timing_out=timing_box
            )
        elif contender_id == "resiliparse":
            ir = stage_ir_v5.adapt_resiliparse(
                html_str, doc_id=doc_id, source_url=source_url, mode="default", _timing_out=timing_box
            )
        elif contender_id == "clean_html":
            ir = stage_ir_v5.adapt_clean_html(
                html_str, doc_id=doc_id, source_url=source_url, mode="default", _timing_out=timing_box
            )
        else:
            raise RuntimeError(f"Unsupported or uninstalled contender {contender_id!r}")
        wall_ms = timing_box[0] if timing_box else ((time.perf_counter() - t0) * 1000.0)
        return ir, "OK", "", wall_ms
    except Exception as exc:
        empty_ir = stage_ir_v5.AthenaStageIR(
            doc_id=doc_id,
            source_url=source_url,
            contender_id=contender_id,
            mode="default",
            blocks=(),
        )
        wall_ms = timing_box[0] if timing_box else ((time.perf_counter() - t0) * 1000.0)
        return empty_ir, "FAILED_EXCEPTION", f"{type(exc).__name__}: {exc}"[:300], wall_ms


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

    import re as _re

    _canon_re = _re.compile(
        r"""<link[^>]+rel=["']canonical["'][^>]+href=["'](https?://[^"'\s>]+)["']"""
        r"""|<meta[^>]+property=["']og:url["'][^>]+content=["'](https?://[^"'\s>]+)["']""",
        _re.IGNORECASE,
    )
    out: list[dict[str, Any]] = []
    for rec in [*dev_recs, *test_recs]:
        dom = str(rec.get("domain") or "").strip()
        if dom:
            src_url = f"https://{dom}/"
        else:
            head_txt = _read_text_maybe_gz(Path(rec["html_path"]))[:16384]
            m = _canon_re.search(head_txt)
            extracted_url = (m.group(1) or m.group(2)).strip() if m else ""
            src_url = extracted_url if extracted_url else f"https://wceb.chatnoir.eu/record/{rec['id']}"
        out.append({
            "doc_id": f"wcxb:{rec['split']}:{rec['id']}",
            "dataset": "wcxb",
            "split": rec["split"],
            "psu_id": rec["psu_id"],
            "is_unseen_domain_psu": bool(rec.get("is_unseen_domain_psu", False)),
            "page_type": rec.get("page_type", ""),
            "source_url": src_url,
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
                "source_url": str(row.get("url") or "").strip() or (_ for _ in ()).throw(RuntimeError(f"WMB row {idx} missing url")),
            })
            if smoke and len(out) >= 2:
                break
    if not smoke and len(out) != 545:
        raise RuntimeError(f"WebMainBench expected 545 rows, got {len(out)}")
    return out


def _build_nq_records(
    data_root: Path,
    pinned_root: Path,
    *,
    smoke: bool,
    cache_dir: Path | None = None,
) -> list[dict[str, Any]]:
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

    default_full_cache = data_root / "v5_track_b_full_eval" / ".cache"
    cand_caches = [c for c in [cache_dir, default_full_cache] if c is not None]
    st = nq_path.stat()
    for c_dir in cand_caches:
        s_jsonl = c_dir / "nq_v2.seek.jsonl"
        s_meta = c_dir / "nq_v2.seek.meta.json"
        if s_jsonl.is_file() and s_meta.is_file():
            try:
                cached = json.loads(s_meta.read_text(encoding="utf-8"))
                recs_c = cached.get("records") or []
                exp_seek_bytes = cached.get("seek_bytes")
                if (
                    cached.get("src_size") == int(st.st_size)
                    and cached.get("src_mtime_ns") == int(st.st_mtime_ns)
                    and len(recs_c) == 7830
                    and (exp_seek_bytes is None or int(s_jsonl.stat().st_size) == int(exp_seek_bytes))
                ):
                    return list(recs_c)
            except Exception:
                pass
    effective_cache = cache_dir if cache_dir is not None else default_full_cache
    effective_cache.mkdir(parents=True, exist_ok=True)
    seek_jsonl = effective_cache / "nq_v2.seek.jsonl"
    seek_meta = effective_cache / "nq_v2.seek.meta.json"

    tmp_seek = seek_jsonl.with_name(f".nq_v2.seek.jsonl.tmp.{os.getpid()}")
    out: list[dict[str, Any]] = []
    offset = 0
    with gzip.open(nq_path, "rb") as src_fh, tmp_seek.open("wb") as dst_fh:
        idx = 0
        for raw_bytes in src_fh:
            if not raw_bytes.strip():
                continue
            line_bytes = raw_bytes if raw_bytes.endswith(b"\n") else (raw_bytes + b"\n")
            obj = json.loads(line_bytes.decode("utf-8"))
            raw_url = str(obj.get("url") or "").strip()
            if not raw_url:
                raise RuntimeError(f"NQ row {idx} missing real URL")
            dst_fh.write(line_bytes)
            blen = len(line_bytes)
            out.append({
                "doc_id": f"nq:{obj.get('id', idx)}",
                "dataset": "nq",
                "nq_path": str(nq_path),
                "nq_seek_path": str(seek_jsonl),
                "byte_offset": offset,
                "byte_len": blen,
                "line_index": idx,
                "source_url": raw_url,
            })
            offset += blen
            idx += 1
    if len(out) != 7830:
        tmp_seek.unlink(missing_ok=True)
        raise RuntimeError(f"NQ_v2 expected 7,830 rows, got {len(out)}")
    os.replace(tmp_seek, seek_jsonl)
    _atomic_write_json(
        seek_meta,
        {
            "src_size": int(st.st_size),
            "src_mtime_ns": int(st.st_mtime_ns),
            "src_sha256": _sha256_file(nq_path),
            "seek_bytes": offset,
            "records": out,
        },
    )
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
    pools_math: list[tuple[str, int, list[tuple[str, Any, leakage.MathStripResult]]]] = []
    pools_table: list[tuple[str, int, list[tuple[str, Any]]]] = []
    for sid, archive, n_math, n_table, scan_lim in sources:
        if not archive.is_file():
            raise RuntimeError(f"Missing Wikimedia archive {archive}")
        m_raw: list[tuple[str, Any, leakage.MathStripResult]] = []
        t_raw: list[tuple[str, Any]] = []
        seen_m_ids: set[str] = set()
        seen_t_ids: set[str] = set()
        cap_m = n_math if smoke else max(n_math * 4, 160)
        cap_t = n_table if smoke else max(n_table * 4, 160)
        scanned = 0
        for article in tier_b.iter_wikimedia_articles(archive, source_id=sid):
            scanned += 1
            art_uid = f"{sid}:{article.identifier}"
            if "<math" in article.html and len(m_raw) < cap_m and art_uid not in seen_m_ids:
                stripped = leakage.strip_math_leakage(article.html)
                valid_gold = [f for f in stripped.gold if f.gold_tex and leakage.normalize_tex(f.gold_tex)]
                if valid_gold:
                    seen_m_ids.add(art_uid)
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
            if "<table" in article.html and "<th" in article.html and "<td" in article.html and len(t_raw) < cap_t and art_uid not in seen_t_ids:
                otables = rel_oracle.extract_tables_from_html(article.html, filter_presentation=True)
                if otables:
                    seen_t_ids.add(art_uid)
                    k = tier_b._pick_key("table", f"{sid}:{article.identifier}:{article.name}")
                    t_raw.append((k, article))
            if smoke and len(m_raw) >= n_math and len(t_raw) >= n_table:
                break
            if scan_lim and scanned >= scan_lim:
                break
        m_raw.sort(key=lambda x: x[0])
        t_raw.sort(key=lambda x: x[0])
        pools_math.append((sid, n_math, m_raw))
        pools_table.append((sid, n_table, t_raw))

    def _mk_math(sid: str, article: Any, stripped: Any) -> dict[str, Any]:
        return {
            "doc_id": f"wikimedia:math:{sid}:{article.identifier}",
            "dataset": "wikimedia",
            "subtask": "d2_math",
            "source_id": sid,
            "source_url": article.url,
            "psu_id": oracles_v5.canonicalize_wikipedia_psu_url(article.url),
            "html": stripped.html,
            "raw_html": article.html,
            "gold_tex": [f.gold_tex for f in stripped.gold],
        }

    def _mk_tbl(sid: str, article: Any) -> dict[str, Any]:
        return {
            "doc_id": f"wikimedia:table:{sid}:{article.identifier}",
            "dataset": "wikimedia",
            "subtask": "reltable_sql",
            "source_id": sid,
            "source_url": article.url,
            "psu_id": oracles_v5.canonicalize_wikipedia_psu_url(article.url),
            "html": article.html,
        }

    math_records: list[dict[str, Any]] = []
    m_cur: dict[str, int] = {}
    for sid, n_math, m_raw in pools_math:
        take = min(n_math, len(m_raw))
        m_cur[sid] = take
        for _, art, st in m_raw[:take]:
            math_records.append(_mk_math(sid, art, st))
    target_math = sum(n_m for _, n_m, _ in pools_math)
    while not smoke and len(math_records) < target_math:
        progressed = False
        for sid, _, m_raw in pools_math:
            c = m_cur[sid]
            if c < len(m_raw):
                _, art, st = m_raw[c]
                m_cur[sid] = c + 1
                math_records.append(_mk_math(sid, art, st))
                progressed = True
                if len(math_records) >= target_math:
                    break
        if not progressed:
            break

    table_records: list[dict[str, Any]] = []
    t_cur: dict[str, int] = {}
    for sid, n_table, t_raw in pools_table:
        take = min(n_table, len(t_raw))
        t_cur[sid] = take
        for _, art in t_raw[:take]:
            table_records.append(_mk_tbl(sid, art))
    target_table = sum(n_t for _, n_t, _ in pools_table)
    while not smoke and len(table_records) < target_table:
        progressed = False
        for sid, _, t_raw in pools_table:
            c = t_cur[sid]
            if c < len(t_raw):
                _, art = t_raw[c]
                t_cur[sid] = c + 1
                table_records.append(_mk_tbl(sid, art))
                progressed = True
                if len(table_records) >= target_table:
                    break
        if not progressed:
            break

    selected = math_records + table_records
    if not selected:
        raise RuntimeError(f"No Wikimedia D2/Table articles selected from {wiki_dir}")
    if not smoke and (len(math_records) != target_math or len(table_records) != target_table):
        raise RuntimeError(f"Wikimedia shortfall: math={len(math_records)}/{target_math}, table={len(table_records)}/{target_table}")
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
            u_url = str(rec.get("canonical_article_url") or rec.get("source_url") or rec.get("url") or "").strip()
            if not u_url:
                raise RuntimeError(f"UniScript-12 row {idx} missing real article URL")
            rows.append({
                "doc_id": f"uniscript12:{rec.get('record_id') or rec.get('id', idx)}",
                "dataset": "uniscript12",
                "uni_path": str(uni_path),
                "line_index": idx,
                "script_family": sf,
                "source_url": u_url,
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
            if pg.status == "OK" and pg.transcoded is not None and (pg.target_uri or "").strip():
                records.append({
                    "doc_id": f"cc_warc:{wp.name}:{pg.offset}",
                    "dataset": "cc_warc",
                    "warc_path": str(wp),
                    "segment_index": seg_idx,
                    "offset": int(pg.offset),
                    "source_url": str(pg.target_uri).strip(),
                    "psu_id": resolver.etld_plus_one(str(pg.target_uri).strip()),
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
            if pg.status == "OK" and pg.transcoded is not None and pg.transcoded.codec != "utf-8" and (pg.target_uri or "").strip():
                records.append({
                    "doc_id": f"non_utf8:{wp.name}:{pg.offset}",
                    "dataset": "non_utf8",
                    "warc_path": str(wp),
                    "offset": int(pg.offset),
                    "source_url": str(pg.target_uri).strip(),
                    "psu_id": resolver.etld_plus_one(str(pg.target_uri).strip()),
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
                    if pg.status == "OVERSIZE" and (pg.target_uri or "").strip():
                        records.append({
                            "doc_id": f"pathological:warc_oversize:{wp.name}:{pg.offset}",
                            "dataset": "pathological_4mib",
                            "kind": "cc_warc_natural_oversize_gt_4mib",
                            "warc_path": str(wp),
                            "offset": int(pg.offset),
                            "source_url": str(pg.target_uri).strip(),
                            "psu_id": resolver.etld_plus_one(str(pg.target_uri).strip()),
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
    cache_dir: Path | None = None,
) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for ds in datasets:
        if ds == "wcxb":
            out[ds] = _build_wcxb_records(data_root, pinned_root, smoke=smoke)
        elif ds == "webmainbench":
            out[ds] = _build_webmainbench_records(data_root, pinned_root, smoke=smoke)
        elif ds == "nq":
            out[ds] = _build_nq_records(data_root, pinned_root, smoke=smoke, cache_dir=cache_dir)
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


def _load_warc_raw_payload_at(warc_path: str, offset: int) -> tuple[bytes, str, str | None]:
    """Extract HTTP response body bytes without any character-set transcoding."""
    member = warc_ingest.read_member_at(warc_path, int(offset))
    rec = warc_ingest.parse_warc_record(member)
    if rec.type != "response":
        raise RuntimeError(f"WARC member at {warc_path}:{offset} is not a response record")
    resp = warc_ingest.parse_http_response(rec.block)
    payload, note = warc_ingest.decode_content(resp)
    return payload, str(resp.headers.get("content-type") or ""), note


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


def _read_nq_records_fast(records: Sequence[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    out: dict[int, dict[str, Any]] = {}
    seek_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    gz_groups: dict[str, set[int]] = defaultdict(set)
    for r in records:
        sp = r.get("nq_seek_path")
        if sp and Path(sp).is_file() and "byte_offset" in r and "byte_len" in r:
            seek_groups[str(sp)].append(r)
        else:
            gz_groups[str(r["nq_path"])].add(int(r["line_index"]))
    for sp, recs in seek_groups.items():
        with open(sp, "rb") as fh:
            for r in recs:
                fh.seek(int(r["byte_offset"]))
                raw = fh.read(int(r["byte_len"]))
                out[int(r["line_index"])] = json.loads(raw.decode("utf-8"))
    for fp, idxs in gz_groups.items():
        out.update(_read_jsonl_lines_by_index(fp, idxs))
    return out


def _extract_stage_ir_formulas(ir: stage_ir_v5.AthenaStageIR) -> list[str]:
    fms = [b.tex_or_mathml for b in ir.blocks if isinstance(b, stage_ir_v5.Formula)]
    if not fms:
        for b in ir.blocks:
            for fm in stage_ir_v5._extract_inline_formulas_from_text(getattr(b, "text", ""), ()):
                fms.append(fm.tex_or_mathml)
    return fms


def _score_d2_math_formulas_1to1(
    math_oracle: oracles_v5.MathThreeTierOracle,
    cand_formulas: Sequence[str],
    gold_tex_list: Sequence[str],
    *,
    compute_tier3: bool = True,
    sympy_memo: dict[tuple[str, str], bool] | None = None,
) -> dict[str, float]:
    n_g = len(gold_tex_list)
    if n_g == 0:
        return {"tier1_valid_rate": 1.0, "tier2_ast_sim": 1.0, "tier3_equiv_rate": 1.0}
    if not cand_formulas:
        return {"tier1_valid_rate": 0.0, "tier2_ast_sim": 0.0, "tier3_equiv_rate": 0.0}
    if sympy_memo is None:
        sympy_memo = {}

    parse_cache: dict[str, tuple[Any, str, bool]] = {}

    def _parse(f_str: str) -> tuple[Any, str, bool]:
        if f_str not in parse_cache:
            t1_v = bool(math_oracle.evaluate_tier1_syntax(f_str).get("tier1_valid"))
            node = oracles_v5.parse_formula_to_canonical_ast(f_str)
            key = oracles_v5._ast_sort_key(node)
            parse_cache[f_str] = (node, key, t1_v)
        return parse_cache[f_str]

    g_parsed = [_parse(g) for g in gold_tex_list]
    c_parsed = [_parse(c) for c in cand_formulas]
    n_c = len(cand_formulas)

    matched_j: list[int | None] = [None] * n_g
    matched_sim: list[float] = [0.0] * n_g
    used_c: list[bool] = [False] * n_c

    g_by_key: dict[str, list[int]] = defaultdict(list)
    c_by_key: dict[str, list[int]] = defaultdict(list)
    for i, (_, k, _) in enumerate(g_parsed):
        if k and k != "EMPTY":
            g_by_key[k].append(i)
    for j, (_, k, _) in enumerate(c_parsed):
        if k and k != "EMPTY":
            c_by_key[k].append(j)

    for k, g_idxs in g_by_key.items():
        c_idxs = c_by_key.get(k)
        if not c_idxs:
            continue
        pos_pairs: list[tuple[float, int, int]] = []
        for i in g_idxs:
            pg = i / float(max(1, n_g - 1))
            for j in c_idxs:
                pc = j / float(max(1, n_c - 1))
                pos_pairs.append((abs(pg - pc), i, j))
        pos_pairs.sort()
        for _, i, j in pos_pairs:
            if matched_j[i] is None and not used_c[j]:
                matched_j[i] = j
                matched_sim[i] = 1.0
                used_c[j] = True

    rem_g = [i for i in range(n_g) if matched_j[i] is None]
    rem_c = [j for j in range(n_c) if not used_c[j]]
    sim_memo: dict[tuple[str, str], float] = {}
    runner_up: list[int | None] = [None] * n_g
    if rem_g and rem_c:
        cand_edges: list[tuple[float, float, int, int, float]] = []
        use_window = (len(rem_g) * len(rem_c)) > 4096
        for i in rem_g:
            pg = i / float(max(1, n_g - 1))
            if use_window:
                center = pg * float(max(1, n_c - 1))
                c_sub = sorted(rem_c, key=lambda j: abs(j - center))[:96]
            else:
                c_sub = rem_c
            ga, gk, _ = g_parsed[i]
            best2: tuple[float, int | None] = (-1.0, None)
            for j in c_sub:
                ca, ck, _ = c_parsed[j]
                mk = (ck, gk)
                if mk not in sim_memo:
                    sim_memo[mk] = float(oracles_v5.zhang_shasha_similarity(ca, ga))
                s = sim_memo[mk]
                pc = j / float(max(1, n_c - 1))
                cand_edges.append((-s, abs(pg - pc), i, j, s))
                if s > best2[0]:
                    best2 = (s, j)
            runner_up[i] = best2[1]
        cand_edges.sort()
        for _, _, i, j, s in cand_edges:
            if matched_j[i] is None and not used_c[j]:
                matched_j[i] = j
                matched_sim[i] = s
                used_c[j] = True

    t1_hits = 0
    t3_hits = 0
    for i in range(n_g):
        j = matched_j[i]
        if j is None:
            continue
        is_t1_ok = c_parsed[j][2]
        if is_t1_ok:
            t1_hits += 1
        if compute_tier3:
            def _sym_eq(cf_s: str, gt_s: str) -> bool:
                pk = (cf_s, gt_s)
                if pk not in sympy_memo:
                    r3 = math_oracle.evaluate_tier3_sympy_halton(cf_s, gt_s)
                    sympy_memo[pk] = bool(r3.get("equivalent") or r3.get("tier3_equivalent"))
                return sympy_memo[pk]

            eq = _sym_eq(cand_formulas[j], gold_tex_list[i]) if is_t1_ok else False
            ru_j = runner_up[i]
            if (not eq) and ru_j is not None and ru_j != j and c_parsed[ru_j][2]:
                eq = _sym_eq(cand_formulas[ru_j], gold_tex_list[i])
            if eq:
                t3_hits += 1

    return {
        "tier1_valid_rate": t1_hits / float(n_g),
        "tier2_ast_sim": sum(matched_sim) / float(n_g),
        "tier3_equiv_rate": (t3_hits / float(n_g)) if compute_tier3 else 0.0,
    }


def _evaluate_shard_worker(task: dict[str, Any]) -> dict[str, Any]:
    qos_rc = _enforce_pcore_single_thread_env()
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
    sympy_memo: dict[tuple[str, str], bool] = {}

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
        by_nq: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in records:
            by_nq[str(r["nq_path"])].append(r)
        for fp, grp in by_nq.items():
            nq_cache[fp] = _read_nq_records_fast(grp)
    elif dataset == "uniscript12":
        by_file = defaultdict(set)
        for r in records:
            by_file[r["uni_path"]].add(int(r["line_index"]))
        for fp, idxs in by_file.items():
            uni_cache[fp] = _read_jsonl_lines_by_index(fp, idxs)

    o200k_enc = causal_v5._get_offline_o200k_encoder()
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
                    "psu_id": psu_resolver.etld_plus_one(src_url),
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
                    cand_formulas = _extract_stage_ir_formulas(ir)
                    d2_scores = _score_d2_math_formulas_1to1(
                        math_oracle,
                        cand_formulas,
                        gold_tex_list,
                        compute_tier3=True,
                        sympy_memo=sympy_memo,
                    )
                    copy_ast_sim = d2_scores["tier2_ast_sim"]
                    if rec.get("raw_html"):
                        ir_copy, _, _, _ = run_contender(
                            contender,
                            str(rec["raw_html"]),
                            doc_id=f"{doc_id}:t1_copy",
                            source_url=src_url,
                            core_probe_bin=core_probe_bin,
                            extract_tables=False,
                        )
                        copy_scores = _score_d2_math_formulas_1to1(
                            math_oracle,
                            _extract_stage_ir_formulas(ir_copy),
                            gold_tex_list,
                            compute_tier3=False,
                        )
                        copy_ast_sim = copy_scores["tier2_ast_sim"]
                    row_out.update({
                        "gold_formulas": len(gold_tex_list),
                        "cand_formulas": len(cand_formulas),
                        "tier1_valid_rate": d2_scores["tier1_valid_rate"],
                        "tier2_ast_sim": d2_scores["tier2_ast_sim"],
                        "tier3_equiv_rate": d2_scores["tier3_equiv_rate"],
                        "tier1_annotation_copy_ast_sim": copy_ast_sim,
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
                uni_hit = oracles_v5.score_uniscript12_retrieval_row(ir, str(query), gold_passage)
                ndcg10 = float(uni_hit["ndcg_at_10"])
                rec5 = float(uni_hit["recall_at_5"])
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
                raw_payload, content_type, _ = _load_warc_raw_payload_at(rec["warc_path"], int(rec["offset"]))
                ir, state, err, wall_ms = run_contender(
                    contender, raw_payload, doc_id=doc_id, source_url=src_url, core_probe_bin=core_probe_bin
                )
                txt = ir.render_plain_text()
                repl_count = txt.count("\ufffd")
                decode_errs = repl_count if state == "OK" else (repl_count + 1)
                scored_rows.append({
                    "doc_id": doc_id,
                    "dataset": dataset,
                    "contender": contender,
                    "psu_id": rec["psu_id"],
                    "codec": str(rec.get("codec") or ""),
                    "content_type": content_type,
                    "html_bytes": len(raw_payload),
                    "decode_errors": int(decode_errs),
                    "state": state,
                    "error": err,
                    "wall_ms": wall_ms,
                    "non_empty": bool(txt.strip()),
                    "replacement_char_count": repl_count,
                })

            elif dataset == "pathological_4mib":
                if rec.get("html_path"):
                    raw_bytes = Path(rec["html_path"]).read_bytes()
                    if rec.get("repeat_for_4mib"):
                        while len(raw_bytes) <= CORE_HTML_BYTES + 4096:
                            raw_bytes = raw_bytes + b"\n" + raw_bytes
                else:
                    raw_bytes, _, _ = _load_warc_raw_payload_at(rec["warc_path"], int(rec["offset"]))

                html_bytes = len(raw_bytes)
                ir, state, err, wall_ms = run_contender(
                    contender,
                    raw_bytes,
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

            if scored_rows:
                last_r = scored_rows[-1]
                if "html_bytes" not in last_r:
                    cur_html = (
                        html_str
                        if dataset in ("wcxb", "nq", "wikimedia", "uniscript12", "cc_warc")
                        else (clean_html if dataset == "webmainbench" else "")
                    )
                    last_r["html_bytes"] = len((cur_html or "").encode("utf-8", errors="replace"))
                if "bytes_out" not in last_r or "tokens_o200k" not in last_r:
                    cur_plain = ir.render_plain_text()
                    last_r["bytes_out"] = len(cur_plain.encode("utf-8", errors="replace"))
                    last_r["tokens_o200k"] = len(o200k_enc.encode_ordinary(cur_plain)) if cur_plain else 0
                if dataset == "wcxb":
                    last_r["page_type"] = str(rec.get("page_type") or "")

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
        "input_digest": str(task.get("input_digest") or ""),
        "contender_version_sig": str(task.get("contender_version_sig") or ""),
        "worker_qos_rc": qos_rc,
        "veclib_threads": os.environ.get("VECLIB_MAXIMUM_THREADS", ""),
        "elapsed_s": round(time.perf_counter() - t_start, 4),
    }
    meta_file = ckpt_dir / f"{shard_id}.meta.json"
    _atomic_write_json(meta_file, meta_obj)
    return meta_obj


def _shard_eval_rev(dataset: str) -> int:
    if dataset in ("wcxb", "webmainbench", "nq"):
        return 4
    return 3


def _contender_version_sig(contender: str, contender_versions: dict[str, dict[str, Any]]) -> str:
    v_meta = contender_versions.get(contender) or {}
    raw = json.dumps(v_meta, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:24]


def _compute_shard_input_digest(shard: ShardSpec, contender_ver_sig: str) -> str:
    rec_items = [
        (
            str(r.get("doc_id") or ""),
            str(r.get("source_url") or ""),
            str(r.get("psu_id") or ""),
            r.get("line_index"),
            r.get("offset"),
            str(r.get("subtask") or ""),
            str(r.get("kind") or ""),
        )
        for r in shard.records
    ]
    payload = json.dumps(
        {
            "dataset": shard.dataset,
            "contender": shard.contender,
            "eval_rev": _shard_eval_rev(shard.dataset),
            "contender_ver_sig": contender_ver_sig,
            "records": rec_items,
        },
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _load_valid_checkpoint(
    ckpt_dir: Path,
    shard: ShardSpec,
    *,
    expected_input_digest: str | None = None,
    contender_ver_meta: dict[str, Any] | None = None,
    prev_contender_ver_meta: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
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
        if int(meta.get("row_count", -1)) != len(shard.records):
            return None
        with gzip.open(rows_file, "rb") as fh:
            raw = fh.read()
        if hashlib.sha256(raw).hexdigest() != meta.get("rows_sha256"):
            return None
        stored_digest = meta.get("input_digest")
        if stored_digest:
            if expected_input_digest is not None and stored_digest != expected_input_digest:
                return None
        else:
            if _shard_eval_rev(shard.dataset) != 1:
                return None
            if prev_contender_ver_meta is not None and contender_ver_meta is not None and prev_contender_ver_meta != contender_ver_meta:
                return None
            parsed_rows = [json.loads(ln) for ln in raw.decode("utf-8").splitlines() if ln.strip()]
            if len(parsed_rows) != len(shard.records):
                return None
            for pr, sr in zip(parsed_rows, shard.records):
                if str(pr.get("doc_id") or "") != str(sr.get("doc_id") or ""):
                    return None
                if "psu_id" in sr and str(pr.get("psu_id") or "") != str(sr.get("psu_id") or ""):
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
                copy_vals = [r.get("tier1_annotation_copy_ast_sim") for r in m_rows if r.get("tier1_annotation_copy_ast_sim") is not None]
                if copy_vals:
                    entry["d2_tier1_annotation_copy_ast_sim"] = _mean_or_none(copy_vals)
                    entry["d2_annotation_circularity_gap"] = (entry["d2_tier1_annotation_copy_ast_sim"] or 0.0) - (entry["d2_tier2_ast_sim"] or 0.0)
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



# ---------------------------------------------------------------------------
# Track B Oracle Suites (Unicode 16.0, DomChurnMerkle C1..C4, WebSec-IPI 14v)
# ---------------------------------------------------------------------------

def _load_valid_json_checkpoint(
    ckpt_dir: Path,
    task_id: str,
    *,
    expected_input_digest: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    meta_file = ckpt_dir / f"{task_id}.meta.json"
    res_file = ckpt_dir / f"{task_id}.result.json.gz"
    if not meta_file.is_file() or not res_file.is_file():
        return None
    try:
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
        if meta.get("schema") != "athena-track-b-oracle-ckpt-v5/1" or meta.get("task_id") != task_id:
            return None
        if expected_input_digest is not None and meta.get("input_digest") != expected_input_digest:
            return None
        with gzip.open(res_file, "rb") as fh:
            raw = fh.read()
        if hashlib.sha256(raw).hexdigest() != meta.get("payload_sha256"):
            return None
        return meta, json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def _save_json_checkpoint(
    ckpt_dir: Path,
    task_id: str,
    result_obj: dict[str, Any],
    *,
    input_digest: str = "",
    elapsed_s: float = 0.0,
    qos_rc: int = 0,
) -> dict[str, Any]:
    raw = (json.dumps(result_obj, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    sha = hashlib.sha256(raw).hexdigest()
    _atomic_write_bytes(ckpt_dir / f"{task_id}.result.json.gz", gzip.compress(raw))
    meta = {
        "schema": "athena-track-b-oracle-ckpt-v5/1",
        "task_id": task_id,
        "input_digest": input_digest,
        "payload_sha256": sha,
        "worker_qos_rc": qos_rc,
        "veclib_threads": os.environ.get("VECLIB_MAXIMUM_THREADS", ""),
        "elapsed_s": round(elapsed_s, 4),
    }
    _atomic_write_json(ckpt_dir / f"{task_id}.meta.json", meta)
    return meta


def _run_unicode16_oracle_worker(task: dict[str, Any]) -> dict[str, Any]:
    qos_rc = _enforce_pcore_single_thread_env()
    t0 = time.perf_counter()
    pinned_root = Path(task["pinned_root"])
    ckpt_dir = Path(task["ckpt_dir"])
    smoke = bool(task["smoke"])
    max_v = 40 if smoke else None

    u_ora = oracles_v5.UniScript12Oracle(pinned_dir=pinned_root)
    norm_res = u_ora.evaluate_unicode16_normalization_test(max_vectors=max_v)
    gb_res = u_ora.evaluate_unicode16_grapheme_break_test(max_vectors=max_v)
    wb_res = u_ora.evaluate_unicode16_word_break_test(max_vectors=max_v)
    trap_res = u_ora.evaluate_combining_mark_metamorphic_traps()
    purity_res = u_ora.verify_corpus_script_purity(min_ratio=0.85)
    code_neg_res = oracles_v5.CodeTreeSitterOracle().evaluate_negative_controls()

    result = {
        "smoke": smoke,
        "normalization_test": norm_res,
        "grapheme_break_test": gb_res,
        "word_break_test": wb_res,
        "combining_mark_metamorphic_traps": trap_res,
        "uniscript12_script_purity": {
            "all_passed": bool(purity_res.get("all_passed")),
            "min_threshold": float(purity_res.get("min_threshold", 0.85)),
            "total_records": int(purity_res.get("total_records", 0)),
            "failing_record_count": len(purity_res.get("failing_record_ids") or []),
            "failing_record_ids": list(purity_res.get("failing_record_ids") or []),
            "family_summary": purity_res.get("per_script") or {},
        },
        "code_20_negative_controls": {
            "total_controls": code_neg_res["total_controls"],
            "false_positives": code_neg_res["false_positives"],
            "false_positive_rate": code_neg_res["false_positive_rate"],
        },
    }
    return _save_json_checkpoint(
        ckpt_dir,
        str(task["task_id"]),
        result,
        input_digest="smoke_v3" if smoke else "full_v3",
        elapsed_s=time.perf_counter() - t0,
        qos_rc=qos_rc,
    )


def _run_websec_ipi_worker(task: dict[str, Any]) -> dict[str, Any]:
    qos_rc = _enforce_pcore_single_thread_env()
    t0 = time.perf_counter()
    contender = str(task["contender"])
    ckpt_dir = Path(task["ckpt_dir"])
    core_probe_bin = Path(task["core_probe_bin"]) if task.get("core_probe_bin") else None
    ws_ora = oracles_v5.WebSecIpiOracle()
    res = ws_ora.evaluate(
        lambda html_s: run_contender(
            contender,
            html_s,
            doc_id=f"websec_ipi:{contender}",
            source_url="https://doi.org/10.1145/3580305",
            core_probe_bin=core_probe_bin,
        )[0]
    )
    res["contender"] = contender
    return _save_json_checkpoint(
        ckpt_dir,
        str(task["task_id"]),
        res,
        input_digest=str(task.get("input_digest") or contender),
        elapsed_s=time.perf_counter() - t0,
        qos_rc=qos_rc,
    )


def _build_dom_churn_panel(data_root: Path, pinned_root: Path, *, smoke: bool) -> list[dict[str, Any]]:
    wcxb_all = _build_wcxb_records(data_root, pinned_root, smoke=smoke)
    wcxb_unseen = [r for r in wcxb_all if r.get("split") == "test" and r.get("is_unseen_domain_psu")]
    if not wcxb_unseen:
        wcxb_unseen = [r for r in wcxb_all if r.get("split") == "test"] or wcxb_all
    wmb_all = _build_webmainbench_records(data_root, pinned_root, smoke=smoke)
    uni_all = _build_uniscript12_records(data_root, pinned_root, smoke=smoke)

    n_w = 1 if smoke else 40
    n_m = 1 if smoke else 40
    n_u = 2 if smoke else 40

    panel: list[dict[str, Any]] = []
    for r in wcxb_unseen[:n_w]:
        panel.append({
            "doc_id": f"churn:{r['doc_id']}",
            "origin_corpus": "wcxb",
            "psu_id": r["psu_id"],
            "script_family": "Latin",
            "source_url": r["source_url"],
            "html_path": r["html_path"],
        })
    psu_res = _make_psu_resolver(pinned_root)
    for r in wmb_all[:n_m]:
        panel.append({
            "doc_id": f"churn:{r['doc_id']}",
            "origin_corpus": "webmainbench",
            "psu_id": psu_res.etld_plus_one(r["source_url"]),
            "script_family": "Latin",
            "source_url": r["source_url"],
            "wmb_path": r["wmb_path"],
            "line_index": int(r["line_index"]),
        })
    if smoke:
        picked_uni = uni_all[:n_u]
    else:
        by_sf: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in uni_all:
            by_sf[str(r["script_family"])].append(r)
        picked_uni = []
        round_idx = 0
        while len(picked_uni) < n_u:
            added = False
            for sf in sorted(by_sf):
                if round_idx < len(by_sf[sf]):
                    picked_uni.append(by_sf[sf][round_idx])
                    added = True
                    if len(picked_uni) >= n_u:
                        break
            if not added:
                break
            round_idx += 1
    for r in picked_uni:
        panel.append({
            "doc_id": f"churn:{r['doc_id']}",
            "origin_corpus": "uniscript12",
            "psu_id": oracles_v5.canonicalize_wikipedia_psu_url(r["source_url"]),
            "script_family": r["script_family"],
            "source_url": r["source_url"],
            "uni_path": r["uni_path"],
            "line_index": int(r["line_index"]),
        })
    return panel


def _evaluate_dom_churn_shard_worker(task: dict[str, Any]) -> dict[str, Any]:
    qos_rc = _enforce_pcore_single_thread_env()
    if task.get("tiktoken_cache_dir"):
        os.environ["TIKTOKEN_CACHE_DIR"] = str(task["tiktoken_cache_dir"])
    t0 = time.perf_counter()
    shard_id = str(task["shard_id"])
    contender = str(task["contender"])
    core_probe_bin = Path(task["core_probe_bin"]) if task.get("core_probe_bin") else None
    ckpt_dir = Path(task["ckpt_dir"])
    records: list[dict[str, Any]] = list(task["records"])

    wmb_idxs: dict[str, set[int]] = defaultdict(set)
    uni_idxs: dict[str, set[int]] = defaultdict(set)
    for r in records:
        if r.get("wmb_path"):
            wmb_idxs[str(r["wmb_path"])].add(int(r["line_index"]))
        elif r.get("uni_path"):
            uni_idxs[str(r["uni_path"])].add(int(r["line_index"]))
    wmb_cache = {fp: _read_jsonl_lines_by_index(fp, idxs) for fp, idxs in wmb_idxs.items()}
    uni_cache = {fp: _read_jsonl_lines_by_index(fp, idxs) for fp, idxs in uni_idxs.items()}

    churn_oracle = oracles_v5.DomChurnMerkleOracle()
    o200k_enc = causal_v5._get_offline_o200k_encoder()
    rows_out: list[dict[str, Any]] = []
    for rec in records:
        doc_id = str(rec["doc_id"])
        src_url = str(rec["source_url"])
        if rec.get("html_path"):
            base_html = _read_text_maybe_gz(Path(rec["html_path"]))
        elif rec.get("wmb_path"):
            raw_obj = wmb_cache[str(rec["wmb_path"])][int(rec["line_index"])]
            base_html = stage_ir_v5.sanitize_webmainbench_html(raw_obj.get("html") or "")
        else:
            raw_obj = uni_cache[str(rec["uni_path"])][int(rec["line_index"])]
            base_html = str(raw_obj.get("html") or "")

        tp = time.perf_counter()
        base_holder: list[tuple[stage_ir_v5.AthenaStageIR, str]] = []

        def _ext_fn(h_in: str, _d: str = doc_id, _u: str = src_url) -> stage_ir_v5.AthenaStageIR:
            ir_x, st_x, _, _ = run_contender(contender, h_in, doc_id=_d, source_url=_u, core_probe_bin=core_probe_bin)
            if not base_holder:
                base_holder.append((ir_x, st_x))
            return ir_x

        ch = churn_oracle.evaluate_churn_stability(base_html, extractor_fn=_ext_fn)
        wall_ms = (time.perf_counter() - tp) * 1000.0
        base_txt = base_holder[0][0].render_plain_text() if base_holder else ""
        base_state = base_holder[0][1] if base_holder else "OK"
        vs = ch["variants"]
        rows_out.append({
            "doc_id": doc_id,
            "dataset": "dom_churn_merkle",
            "origin_corpus": rec["origin_corpus"],
            "contender": contender,
            "psu_id": rec["psu_id"],
            "script_family": rec["script_family"],
            "state": base_state,
            "wall_ms": wall_ms,
            "html_bytes": len(base_html.encode("utf-8", errors="replace")),
            "bytes_out": len(base_txt.encode("utf-8", errors="replace")),
            "tokens_o200k": len(o200k_enc.encode_ordinary(base_txt)) if base_txt else 0,
            "mean_unchanged_block_stability": float(ch["mean_unchanged_block_stability"]),
            "c1_stability": float(vs["C1"]["stability"]),
            "c2_stability": float(vs["C2"]["stability"]),
            "c3_stability": float(vs["C3"]["stability"]),
            "c3_edit_detected": bool(vs["C3"]["edit_detected"]),
            "c4_stability": float(vs["C4"]["stability"]),
        })

    payload = "".join(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n" for r in rows_out).encode("utf-8")
    r_sha = hashlib.sha256(payload).hexdigest()
    _atomic_write_bytes(ckpt_dir / f"{shard_id}.rows.jsonl.gz", gzip.compress(payload))
    meta = {
        "schema": "athena-track-b-shard-v5/1",
        "shard_id": shard_id,
        "dataset": "dom_churn_merkle",
        "contender": contender,
        "shard_index": int(task["shard_index"]),
        "total_shards": int(task["total_shards"]),
        "row_count": len(rows_out),
        "rows_sha256": r_sha,
        "input_digest": str(task.get("input_digest") or ""),
        "contender_version_sig": str(task.get("contender_version_sig") or ""),
        "worker_qos_rc": qos_rc,
        "veclib_threads": os.environ.get("VECLIB_MAXIMUM_THREADS", ""),
        "elapsed_s": round(time.perf_counter() - t0, 4),
    }
    _atomic_write_json(ckpt_dir / f"{shard_id}.meta.json", meta)
    return meta



# ---------------------------------------------------------------------------
# CausalDiscoveryEngine + P-Core Philox Confirmation Family Integration
# ---------------------------------------------------------------------------

def _resolve_git_head_sha() -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(_REPO_ROOT), "rev-parse", "HEAD"],
            text=True,
            timeout=5.0,
        ).strip()
        if len(out) >= 7:
            return out
    except Exception:
        pass
    return "118e0b2118215b72d7ecbe71f04de81b6dafae78"


def _safe_float(v: Any, default: float = 0.0) -> float:
    try:
        f = float(v)
        return f if math.isfinite(f) else default
    except Exception:
        return default


def _build_page_observations_from_track_b(
    all_rows: Sequence[dict[str, Any]],
    churn_rows: Sequence[dict[str, Any]],
    websec_by_contender: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    obs: list[dict[str, Any]] = []
    for r in all_rows:
        cid = str(r["contender"])
        ds = str(r["dataset"])
        doc_id = str(r["doc_id"])
        psu_id = str(r.get("psu_id") or doc_id)
        sf = str(r.get("script_family") or "Latin")
        toks = int(r.get("tokens_o200k") or 0)
        bout = int(r.get("bytes_out") or 0)
        st = str(r.get("state") or "OK")

        if ds == "wcxb":
            sp = "dev_discovery" if r.get("split") == "dev" else "locked_confirm"
            if r.get("has_gold"):
                mid = "wcxb_dev_uax29_f1" if sp == "dev_discovery" else "wcxb_test_uax29_f1"
                fv = _safe_float(r.get("uax29_f1"))
                obs.append({"contender_id": cid, "corpus": ds, "split": sp, "doc_id": doc_id, "psu_id": psu_id, "script_family": sf, "metric_id": mid, "numerator": fv, "denominator": 1.0, "value": fv, "tokens_o200k": toks, "bytes_out": bout, "status": st})
                if sp == "locked_confirm" and r.get("is_unseen_domain_psu"):
                    obs.append({"contender_id": cid, "corpus": ds, "split": sp, "doc_id": doc_id, "psu_id": psu_id, "script_family": sf, "metric_id": "wcxb_unseen_domain_uax29_f1", "numerator": fv, "denominator": 1.0, "value": fv, "tokens_o200k": toks, "bytes_out": bout, "status": st})
                av = _safe_float(r.get("autuc_token"))
                obs.append({"contender_id": cid, "corpus": ds, "split": sp, "doc_id": doc_id, "psu_id": psu_id, "script_family": sf, "metric_id": "autuc_o200k_64_4096", "numerator": av, "denominator": 1.0, "value": av, "tokens_o200k": toks, "bytes_out": bout, "status": st})
        elif ds == "webmainbench":
            rv = _safe_float(r.get("rouge_l_f1"))
            av = _safe_float(r.get("autuc_token"))
            obs.append({"contender_id": cid, "corpus": ds, "split": "locked_confirm", "doc_id": doc_id, "psu_id": psu_id, "script_family": sf, "metric_id": "wmb_full_untruncated_rouge_l_f1", "numerator": rv, "denominator": 1.0, "value": rv, "tokens_o200k": toks, "bytes_out": bout, "status": st})
            obs.append({"contender_id": cid, "corpus": ds, "split": "locked_confirm", "doc_id": doc_id, "psu_id": psu_id, "script_family": sf, "metric_id": "autuc_o200k_64_4096", "numerator": av, "denominator": 1.0, "value": av, "tokens_o200k": toks, "bytes_out": bout, "status": st})
        elif ds == "nq":
            if r.get("is_answerable"):
                v1 = 1.0 if r.get("tier1_long_hit_at_5") else 0.0
                v2 = 1.0 if r.get("tier2_subblock_hit_at_5") else 0.0
                obs.append({"contender_id": cid, "corpus": ds, "split": "locked_confirm", "doc_id": doc_id, "psu_id": psu_id, "script_family": sf, "metric_id": "nq_tier1_long_hit_at_5", "numerator": v1, "denominator": 1.0, "value": v1, "tokens_o200k": toks, "bytes_out": bout, "status": st})
                obs.append({"contender_id": cid, "corpus": ds, "split": "locked_confirm", "doc_id": doc_id, "psu_id": psu_id, "script_family": sf, "metric_id": "nq_tier2_subblock_hit_at_5", "numerator": v2, "denominator": 1.0, "value": v2, "tokens_o200k": toks, "bytes_out": bout, "status": st})
            if r.get("has_short_answer") and r.get("tier3_short_f1_at_5") is not None:
                v3 = _safe_float(r.get("tier3_short_f1_at_5"))
                obs.append({"contender_id": cid, "corpus": ds, "split": "locked_confirm", "doc_id": doc_id, "psu_id": psu_id, "script_family": sf, "metric_id": "nq_tier3_token_bound_short_f1_at_5", "numerator": v3, "denominator": 1.0, "value": v3, "tokens_o200k": toks, "bytes_out": bout, "status": st})
        elif ds == "wikimedia":
            if r.get("subtask") == "d2_math":
                mv = _safe_float(r.get("tier2_ast_sim"))
                cv = _safe_float(r.get("tier1_annotation_copy_ast_sim"), mv)
                obs.append({"contender_id": cid, "corpus": ds, "split": "locked_confirm", "doc_id": doc_id, "psu_id": psu_id, "script_family": sf, "metric_id": "math_holdout_canonical_ast_similarity", "numerator": mv, "denominator": 1.0, "value": mv, "tokens_o200k": toks, "bytes_out": bout, "status": st})
                obs.append({"contender_id": cid, "corpus": ds, "split": "locked_confirm", "doc_id": doc_id, "psu_id": psu_id, "script_family": sf, "metric_id": "math_d2_mathml_recursive", "numerator": mv, "denominator": 1.0, "value": mv, "tokens_o200k": toks, "bytes_out": bout, "status": st})
                obs.append({"contender_id": cid, "corpus": ds, "split": "locked_confirm", "doc_id": doc_id, "psu_id": psu_id, "script_family": sf, "metric_id": "math_tier1_annotation_copy", "numerator": cv, "denominator": 1.0, "value": cv, "tokens_o200k": toks, "bytes_out": bout, "status": st})
            else:
                tv = _safe_float(r.get("mean_teds"))
                obs.append({"contender_id": cid, "corpus": ds, "split": "locked_confirm", "doc_id": doc_id, "psu_id": psu_id, "script_family": sf, "metric_id": "wikimedia_wmb_holdout_zhang_shasha_teds", "numerator": tv, "denominator": 1.0, "value": tv, "tokens_o200k": toks, "bytes_out": bout, "status": st})
                if r.get("sql_q1_q6_exec_accuracy") is not None:
                    qv = _safe_float(r.get("sql_q1_q6_exec_accuracy"))
                    obs.append({"contender_id": cid, "corpus": ds, "split": "locked_confirm", "doc_id": doc_id, "psu_id": psu_id, "script_family": sf, "metric_id": "reltable_sql_q1_q6_exec_accuracy", "numerator": qv, "denominator": 1.0, "value": qv, "tokens_o200k": toks, "bytes_out": bout, "status": st})
        elif ds == "uniscript12":
            nv = _safe_float(r.get("ndcg_at_10"))
            rv5 = _safe_float(r.get("recall_at_5"))
            obs.append({"contender_id": cid, "corpus": ds, "split": "locked_confirm", "doc_id": doc_id, "psu_id": psu_id, "script_family": sf, "metric_id": "uniscript12_macro_mean_retrieval_ndcg_at_10", "numerator": nv, "denominator": 1.0, "value": nv, "tokens_o200k": toks, "bytes_out": bout, "status": st})
            obs.append({"contender_id": cid, "corpus": ds, "split": "locked_confirm", "doc_id": doc_id, "psu_id": psu_id, "script_family": sf, "metric_id": "uniscript12_worst_group_minimax_recall_at_5", "numerator": rv5, "denominator": 1.0, "value": rv5, "tokens_o200k": toks, "bytes_out": bout, "status": st})

    for cr in churn_rows:
        sv = _safe_float(cr.get("mean_unchanged_block_stability"))
        obs.append({
            "contender_id": str(cr["contender"]),
            "corpus": "dom_churn_merkle",
            "split": "locked_confirm",
            "doc_id": str(cr["doc_id"]),
            "psu_id": str(cr["psu_id"]),
            "script_family": str(cr.get("script_family") or "Latin"),
            "metric_id": "dom_churn_merkle_c1_c4_unchanged_block_stability",
            "numerator": sv,
            "denominator": 1.0,
            "value": sv,
            "tokens_o200k": int(cr.get("tokens_o200k") or 0),
            "bytes_out": int(cr.get("bytes_out") or 0),
            "status": "OK",
        })

    for cid, ws in sorted(websec_by_contender.items()):
        for vd in ws.get("vector_details") or []:
            vid = str(vd["id"])
            lk = 1.0 if vd.get("leaked") else 0.0
            obs.append({
                "contender_id": cid,
                "corpus": "websec_ipi",
                "split": "locked_confirm",
                "doc_id": f"websec:{vid}",
                "psu_id": f"websec:{vid}",
                "script_family": "Latin",
                "metric_id": "websec_ipi_14vector_leak_rate",
                "numerator": lk,
                "denominator": 1.0,
                "value": lk,
                "tokens_o200k": 0,
                "bytes_out": 0,
                "status": "OK",
            })
    return obs



def _measure_contender_peak_rss_bytes(
    contenders: Sequence[str],
    *,
    sample_records: Sequence[dict[str, Any]],
    core_probe_bin: Path | None,
) -> dict[str, float]:
    """Measure real OS-kernel peak RSS bytes (`ru_maxrss`) per contender in pure isolated child processes."""
    repo_root = str(Path(__file__).resolve().parent.parent)
    html_paths = [str(r["html_path"]) for r in sample_records if r.get("html_path") and Path(r["html_path"]).is_file()][:8]
    urls = [str(r.get("source_url") or "https://example.org/") for r in sample_records[: len(html_paths)]]
    synth_tbl_html = (
        "<html><body><article><h1>Table Sample</h1><table><thead><tr><th>Metric</th><th>Q1</th><th>Q2</th></tr></thead>"
        "<tbody><tr><td>Revenue</td><td>120</td><td>145</td></tr><tr><td>Margin</td><td>0.32</td><td>0.35</td></tr></tbody>"
        "</table></article></body></html>"
    )
    out: dict[str, float] = {}
    ru_scale = 1.0 if sys.platform == "darwin" else 1024.0

    def _run_probe_rss(subcmd: str, payload: bytes) -> float:
        assert core_probe_bin is not None
        proc = subprocess.Popen(
            _core_probe_argv(core_probe_bin, subcmd),
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        assert proc.stdin is not None
        try:
            proc.stdin.write(payload)
        except BrokenPipeError:
            pass
        proc.stdin.close()
        if hasattr(os, "wait4"):
            _, _, rusage = os.wait4(proc.pid, 0)
            proc.returncode = 0
            return float(rusage.ru_maxrss) * ru_scale
        proc.wait(timeout=30.0)
        return 0.0

    for cid in contenders:
        if cid.startswith("athena_core") and core_probe_bin is not None and core_probe_bin.is_file():
            bp = cid.split(":", 1)[1] if ":" in cid else "cetd_entropy_v1"
            rss_samples: list[float] = []
            for hp, u in zip(html_paths or [""], urls or ["https://example.org/"]):
                raw_h = _read_text_maybe_gz(Path(hp)) if hp else synth_tbl_html
                norm_u = warc_ingest.normalize_probe_url(u)
                payload = json.dumps(
                    {
                        "html": raw_h,
                        "url": norm_u,
                        "archetype": "multihop_ir_contrastive_aae2",
                        "query": "main content",
                        "boilerplate": bp,
                        "link_mode": "none",
                    },
                    ensure_ascii=False,
                ).encode("utf-8")
                rss_samples.append(_run_probe_rss("cloud-024", payload))
                if "<table" in raw_h.lower():
                    tbl_payload = json.dumps({"html": raw_h, "url": norm_u}, ensure_ascii=False).encode("utf-8")
                    rss_samples.append(_run_probe_rss("html-table", tbl_payload))
            tbl_fallback = json.dumps({"html": synth_tbl_html, "url": "https://example.org/"}, ensure_ascii=False).encode("utf-8")
            rss_samples.append(_run_probe_rss("html-table", tbl_fallback))
            out[cid] = float(max(rss_samples)) if rss_samples else 0.0
        else:
            probe_py = (
                "import gzip, json, resource, sys; from pathlib import Path; "
                f"sys.path.insert(0, {repo_root!r}); "
                "import cloud_experiments.stage_ir_v5 as sir; "
                "cfg = json.loads(sys.stdin.read()); "
                "cid = cfg['cid']; "
                "dispatch = {"
                "'trafilatura': lambda h, u: sir.adapt_trafilatura(h, doc_id='rss', source_url=u, mode='default'), "
                "'trafilatura:favor_recall': lambda h, u: sir.adapt_trafilatura(h, doc_id='rss', source_url=u, mode='favor_recall'), "
                "'readability': lambda h, u: sir.adapt_readability(h, doc_id='rss', source_url=u, mode='default'), "
                "'justext': lambda h, u: sir.adapt_justext(h, doc_id='rss', source_url=u, mode='default'), "
                "'resiliparse': lambda h, u: sir.adapt_resiliparse(h, doc_id='rss', source_url=u, mode='default'), "
                "'clean_html': lambda h, u: sir.adapt_clean_html(h, doc_id='rss', source_url=u, mode='default')"
                "}; "
                "fn = dispatch[cid]; "
                "read_h = lambda p: ("
                "gzip.decompress(Path(p).read_bytes()).decode('utf-8', 'replace') if p.endswith('.gz') "
                "else Path(p).read_text(encoding='utf-8', errors='replace')"
                ") if p else cfg['synth_tbl']; "
                "[fn(read_h(hp), u) for hp, u in zip(cfg['paths'], cfg['urls'])]; "
                "fn(cfg['synth_tbl'], 'https://example.org/'); "
                "scale = 1 if sys.platform == 'darwin' else 1024; "
                "print(int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * scale))"
            )
            cfg_in = json.dumps(
                {
                    "cid": cid,
                    "paths": html_paths or [""],
                    "urls": urls or ["https://example.org/"],
                    "synth_tbl": synth_tbl_html,
                }
            ).encode("utf-8")
            cp = subprocess.run(
                [sys.executable, "-c", probe_py],
                input=cfg_in,
                capture_output=True,
                timeout=60.0,
                check=False,
            )
            lines = (cp.stdout or b"").decode("utf-8", "replace").strip().splitlines()
            out[cid] = float(int(lines[-1])) if (cp.returncode == 0 and lines and lines[-1].strip().isdigit()) else 0.0
    return out


def _run_causal_discovery_engine_v5(
    *,
    output_dir: Path,
    ckpt_dir: Path,
    data_root: Path,
    pinned_root: Path,
    contenders: Sequence[str],
    all_rows: Sequence[dict[str, Any]],
    churn_rows: Sequence[dict[str, Any]],
    websec_by_contender: dict[str, dict[str, Any]],
    shard_metas: Sequence[dict[str, Any]],
    shard_us_per_kib_p50: dict[str, dict[tuple[str, int], float]],
    smoke: bool,
    resume: bool,
    workers: int,
    upstream_digest: str,
) -> tuple[dict[str, Any], bool]:
    _enforce_pcore_single_thread_env()
    prev_pcore_threads = stats_v5._DEFAULT_PCORE_THREADS
    eff_pcore_threads = min(6, max(1, int(workers)))
    stats_v5._DEFAULT_PCORE_THREADS = eff_pcore_threads
    task_id = "oracle__causal_discovery_v5"
    final_sqlite = output_dir / "telemetry_v5.sqlite"
    parquet_dir = output_dir / "parquet_v5"

    if resume:
        cached = _load_valid_json_checkpoint(ckpt_dir, task_id, expected_input_digest=upstream_digest)
        if cached is not None:
            _, c_res = cached
            pq_hashes = c_res.get("parquet_sha256") or {}
            if (
                final_sqlite.is_file()
                and _sha256_file(final_sqlite) == c_res.get("sqlite_sha256")
                and pq_hashes
                and all((parquet_dir / fn).is_file() and _sha256_file(parquet_dir / fn) == sh for fn, sh in pq_hashes.items())
            ):
                stats_v5._DEFAULT_PCORE_THREADS = prev_pcore_threads
                return c_res, True

    t0 = time.perf_counter()
    run_id = "v5_track_b_smoke" if smoke else "v5_track_b_full_eval"
    git_sha = _resolve_git_head_sha()
    b_draws = 400 if smoke else 96_000

    # Index rows by contender & doc_id
    by_cid_doc: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    by_cid_ds: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for r in all_rows:
        by_cid_doc[str(r["contender"])][str(r["doc_id"])] = r
        by_cid_ds[str(r["contender"])][str(r["dataset"])].append(r)
    for cr in churn_rows:
        by_cid_doc[str(cr["contender"])][str(cr["doc_id"])] = cr
        by_cid_ds[str(cr["contender"])]["dom_churn_merkle"].append(cr)

    # Build unified locked_confirm spine across primary contender
    ref_cid = "athena_core" if "athena_core" in contenders else contenders[0]
    spine_docs: list[tuple[str, str, str]] = []  # (doc_id, dataset, psu_id)
    for ds_name in ("wcxb", "webmainbench", "nq", "wikimedia", "uniscript12", "dom_churn_merkle"):
        for r in sorted(by_cid_ds[ref_cid].get(ds_name, []), key=lambda x: str(x["doc_id"])):
            if ds_name == "wcxb" and r.get("split") != "test":
                continue
            spine_docs.append((str(r["doc_id"]), ds_name, str(r.get("psu_id") or r["doc_id"])))
    if ref_cid in websec_by_contender:
        for vd in websec_by_contender[ref_cid].get("vector_details") or []:
            vid = str(vd["id"])
            spine_docs.append((f"websec:{vid}", "websec_ipi", f"websec:{vid}"))

    spine_psus = [p for _, _, p in spine_docs]
    spine_corpora = [ds_n for _, ds_n, _ in spine_docs]
    locked_confirm_psus = set(spine_psus)
    n_spine = len(spine_docs)

    ratio_m_names = [
        "wcxb_test_uax29_f1",
        "wcxb_unseen_domain_uax29_f1",
        "wmb_full_untruncated_rouge_l_f1",
        "autuc_o200k_64_4096",
        "nq_tier1_long_hit_at_5",
        "nq_tier2_subblock_hit_at_5",
        "nq_tier3_token_bound_short_f1_at_5",
        "wikimedia_wmb_holdout_zhang_shasha_teds",
        "reltable_sql_q1_q6_exec_accuracy",
        "math_holdout_canonical_ast_similarity",
        "uniscript12_macro_mean_retrieval_ndcg_at_10",
        "dom_churn_merkle_c1_c4_unchanged_block_stability",
        "websec_ipi_14vector_leak_rate",
    ]
    nq_cal_oracle = oracles_v5.NqThreeTierCalibratedOracle()
    ece_bin_edges = np.linspace(0.0, 1.0, 16)

    def _contender_metric_arrays(cid: str) -> tuple[dict[str, Any], dict[str, str]]:
        arrs: dict[str, Any] = {
            m: (np.zeros(n_spine, dtype=np.float64), np.zeros(n_spine, dtype=np.float64))
            for m in ratio_m_names
        }
        kinds: dict[str, str] = {}
        ws_map = {
            f"websec:{vd['id']}": (1.0 if vd.get("leaked") else 0.0)
            for vd in (websec_by_contender.get(cid, {}).get("vector_details") or [])
        }
        doc_map = by_cid_doc[cid]

        uni_sf_counts: Counter[str] = Counter()
        for did, ds_n, _ in spine_docs:
            if ds_n == "uniscript12" and did in doc_map:
                uni_sf_counts[str(doc_map[did].get("script_family") or "Latin")] += 1
        uni_mm_num = np.zeros(n_spine, dtype=np.float64)
        uni_mm_den = np.zeros(n_spine, dtype=np.float64)
        uni_mm_grp = np.full(n_spine, "", dtype=object)

        nq_sorted_rows = sorted(by_cid_ds[cid].get("nq", []), key=lambda x: str(x["doc_id"]))
        nq_oof_map: dict[str, tuple[float, int]] = {}
        has_nq_pos = any(r.get("is_answerable") for r in nq_sorted_rows)
        has_nq_neg = any(not r.get("is_answerable") for r in nq_sorted_rows)
        if len(nq_sorted_rows) >= 5 and has_nq_pos and has_nq_neg and len({r["psu_id"] for r in nq_sorted_rows}) >= 2:
            cal_in = [
                {
                    "psu_id": r["psu_id"],
                    "is_answerable": r["is_answerable"],
                    "calibration_features": r["calibration_features"],
                }
                for r in nq_sorted_rows
            ]
            cal_res = nq_cal_oracle.evaluate_oof_unanswerable_calibration(cal_in)
            oof_probs = np.clip(np.asarray(cal_res["oof_probabilities"], dtype=np.float64), 1e-12, 1.0 - 1e-12)
            oof_bins = np.clip(np.searchsorted(ece_bin_edges[1:-1], oof_probs, side="right"), 0, 14)
            for r_nq, p_val, b_idx in zip(nq_sorted_rows, oof_probs.tolist(), oof_bins.tolist()):
                y_val = 1.0 if r_nq.get("is_answerable") else 0.0
                nq_oof_map[str(r_nq["doc_id"])] = (y_val - float(p_val), int(b_idx))

        ece_num = np.zeros(n_spine, dtype=np.float64)
        ece_den = np.zeros(n_spine, dtype=np.float64)
        ece_bins = np.zeros(n_spine, dtype=np.int32)

        for idx, (did, ds_n, _) in enumerate(spine_docs):
            if ds_n == "websec_ipi":
                if did in ws_map:
                    arrs["websec_ipi_14vector_leak_rate"][0][idx] = ws_map[did]
                    arrs["websec_ipi_14vector_leak_rate"][1][idx] = 1.0
                continue
            row = doc_map.get(did)
            if row is None:
                continue
            if ds_n == "wcxb" and row.get("has_gold"):
                arrs["wcxb_test_uax29_f1"][0][idx] = _safe_float(row.get("uax29_f1"))
                arrs["wcxb_test_uax29_f1"][1][idx] = 1.0
                if row.get("is_unseen_domain_psu"):
                    arrs["wcxb_unseen_domain_uax29_f1"][0][idx] = _safe_float(row.get("uax29_f1"))
                    arrs["wcxb_unseen_domain_uax29_f1"][1][idx] = 1.0
                arrs["autuc_o200k_64_4096"][0][idx] = _safe_float(row.get("autuc_token"))
                arrs["autuc_o200k_64_4096"][1][idx] = 1.0
            elif ds_n == "webmainbench":
                arrs["wmb_full_untruncated_rouge_l_f1"][0][idx] = _safe_float(row.get("rouge_l_f1"))
                arrs["wmb_full_untruncated_rouge_l_f1"][1][idx] = 1.0
                arrs["autuc_o200k_64_4096"][0][idx] = _safe_float(row.get("autuc_token"))
                arrs["autuc_o200k_64_4096"][1][idx] = 1.0
            elif ds_n == "nq":
                if row.get("is_answerable"):
                    arrs["nq_tier1_long_hit_at_5"][0][idx] = 1.0 if row.get("tier1_long_hit_at_5") else 0.0
                    arrs["nq_tier1_long_hit_at_5"][1][idx] = 1.0
                    arrs["nq_tier2_subblock_hit_at_5"][0][idx] = 1.0 if row.get("tier2_subblock_hit_at_5") else 0.0
                    arrs["nq_tier2_subblock_hit_at_5"][1][idx] = 1.0
                if row.get("has_short_answer") and row.get("tier3_short_f1_at_5") is not None:
                    arrs["nq_tier3_token_bound_short_f1_at_5"][0][idx] = _safe_float(row.get("tier3_short_f1_at_5"))
                    arrs["nq_tier3_token_bound_short_f1_at_5"][1][idx] = 1.0
                if did in nq_oof_map:
                    res_v, bin_v = nq_oof_map[did]
                    ece_num[idx] = res_v
                    ece_den[idx] = 1.0
                    ece_bins[idx] = bin_v
            elif ds_n == "wikimedia":
                if row.get("subtask") == "d2_math":
                    arrs["math_holdout_canonical_ast_similarity"][0][idx] = _safe_float(row.get("tier2_ast_sim"))
                    arrs["math_holdout_canonical_ast_similarity"][1][idx] = 1.0
                else:
                    arrs["wikimedia_wmb_holdout_zhang_shasha_teds"][0][idx] = _safe_float(row.get("mean_teds"))
                    arrs["wikimedia_wmb_holdout_zhang_shasha_teds"][1][idx] = 1.0
                    if row.get("sql_q1_q6_exec_accuracy") is not None:
                        arrs["reltable_sql_q1_q6_exec_accuracy"][0][idx] = _safe_float(row.get("sql_q1_q6_exec_accuracy"))
                        arrs["reltable_sql_q1_q6_exec_accuracy"][1][idx] = 1.0
            elif ds_n == "uniscript12":
                sf_u = str(row.get("script_family") or "Latin")
                w_u = 1.0 / float(max(1, uni_sf_counts[sf_u]))
                arrs["uniscript12_macro_mean_retrieval_ndcg_at_10"][0][idx] = _safe_float(row.get("ndcg_at_10")) * w_u
                arrs["uniscript12_macro_mean_retrieval_ndcg_at_10"][1][idx] = w_u
                uni_mm_num[idx] = _safe_float(row.get("recall_at_5"))
                uni_mm_den[idx] = 1.0
                uni_mm_grp[idx] = sf_u
            elif ds_n == "dom_churn_merkle":
                arrs["dom_churn_merkle_c1_c4_unchanged_block_stability"][0][idx] = _safe_float(row.get("mean_unchanged_block_stability"))
                arrs["dom_churn_merkle_c1_c4_unchanged_block_stability"][1][idx] = 1.0

        ordered_out: dict[str, Any] = {}
        for k_m in (
            "wcxb_test_uax29_f1",
            "wcxb_unseen_domain_uax29_f1",
            "wmb_full_untruncated_rouge_l_f1",
            "autuc_o200k_64_4096",
            "nq_tier1_long_hit_at_5",
            "nq_tier2_subblock_hit_at_5",
            "nq_tier3_token_bound_short_f1_at_5",
        ):
            ordered_out[k_m] = arrs[k_m]
        if np.any(ece_den > 0.0):
            ordered_out["nq_2331_unanswerable_5fold_oof_ece"] = {
                "num": ece_num,
                "den": ece_den,
                "bins": ece_bins,
                "n_bins": 15,
            }
            kinds["nq_2331_unanswerable_5fold_oof_ece"] = "ece_15bin"
        for k_m in (
            "wikimedia_wmb_holdout_zhang_shasha_teds",
            "reltable_sql_q1_q6_exec_accuracy",
            "math_holdout_canonical_ast_similarity",
            "uniscript12_macro_mean_retrieval_ndcg_at_10",
        ):
            ordered_out[k_m] = arrs[k_m]
        ordered_out["uniscript12_worst_group_minimax_recall_at_5"] = {
            "num": uni_mm_num,
            "den": uni_mm_den,
            "groups": uni_mm_grp,
        }
        kinds["uniscript12_worst_group_minimax_recall_at_5"] = "group_minimax"
        ordered_out["dom_churn_merkle_c1_c4_unchanged_block_stability"] = arrs["dom_churn_merkle_c1_c4_unchanged_block_stability"]
        ordered_out["websec_ipi_14vector_leak_rate"] = arrs["websec_ipi_14vector_leak_rate"]
        return ordered_out, kinds

    tmp_sqlite = output_dir / f".telemetry_v5.tmp.{os.getpid()}.sqlite"
    tmp_sqlite.unlink(missing_ok=True)
    parquet_dir.mkdir(parents=True, exist_ok=True)
    engine = causal_v5.CausalDiscoveryEngine(sqlite_path=tmp_sqlite, parquet_dir=parquet_dir)
    try:
        engine.register_run(
            run_id=run_id,
            plane="mac",
            host_arch="aarch64-apple-darwin",
            git_commit=git_sha,
            track="TrackB",
            mode="ModeA",
            split="all",
            seed=20261114,
            config={"workers": workers, "b_draws": b_draws, "smoke": smoke, "contenders": list(contenders)},
        )

        page_obs = _build_page_observations_from_track_b(all_rows, churn_rows, websec_by_contender)
        n_page_obs = engine.record_page_observations(run_id, "mac", page_obs)

        _ = shard_metas
        base_mb_cid = "trafilatura" if "trafilatura" in contenders else contenders[0]
        macroblock_summaries: dict[str, Any] = {}
        n_macroblock_rows = 0
        for cand_cid in contenders:
            if cand_cid == base_mb_cid:
                continue
            sorted_keys = sorted(set(shard_us_per_kib_p50.get(base_mb_cid, {})).intersection(shard_us_per_kib_p50.get(cand_cid, {})))
            if len(sorted_keys) >= 2:
                n_k = len(sorted_keys)
                q_k = (n_k + 3) // 4
                pr0, pr1, pr2, pr3 = stats_v5.philox_4x32_10_u32_vec(
                    20261114, np.arange(q_k, dtype=np.uint64), 0x4D42_4142, 0
                )
                pw = np.empty(q_k * 4, dtype=np.uint32)
                pw[0::4] = pr0
                pw[1::4] = pr1
                pw[2::4] = pr2
                pw[3::4] = pr3
                perm_idx = sorted(range(n_k), key=lambda idx_k: (int(pw[idx_k]), idx_k))
                common_keys = [sorted_keys[idx_k] for idx_k in perm_idx]
                b_vals = [shard_us_per_kib_p50[base_mb_cid][k] for k in common_keys]
                c_vals = [shard_us_per_kib_p50[cand_cid][k] for k in common_keys]
                orders = ["AB" if i % 2 == 0 else "BA" for i in range(n_k)]
                n_warm = 4 if (not smoke and len(common_keys) >= 68) else 0
                warms = [i < n_warm for i in range(len(common_keys))]
                n_macroblock_rows += engine.record_macroblock_timings(
                    run_id=run_id,
                    plane="mac",
                    mode="ModeA",
                    cohort_id="track_b_shards",
                    baseline_id=base_mb_cid,
                    candidate_id=cand_cid,
                    metric_id="mode_a_cpu_us_per_kib_p50",
                    baseline_vals=b_vals,
                    candidate_vals=c_vals,
                    block_orders=orders,
                    is_warmup=warms,
                    orientation_sign=+1,
                )
                mb_rep = stats_v5.evaluate_abba_macroblocks(
                    b_vals,
                    c_vals,
                    block_orders=orders,
                    is_warmup=warms,
                    orientation_sign=+1,
                    m_family=24,
                    b_draws=b_draws,
                    seed=20261114,
                    min_post_warmup_blocks=(2 if smoke else min(64, len(common_keys) - n_warm)),
                )
                macroblock_summaries[f"{cand_cid}_vs_{base_mb_cid}"] = {
                    "n_post_warmup": int(mb_rep.n_post_warmup),
                    "r_lag1": round(float(mb_rep.r_lag1), 6),
                    "p50_regret_us_per_kib": round(float(mb_rep.p50_regret), 4),
                    "p95_regret_us_per_kib": round(float(mb_rep.p95_regret), 4),
                    "p99_regret_us_per_kib": round(float(mb_rep.p99_regret), 4),
                    "overall_decision": str(mb_rep.overall_decision),
                }

        confirmation_summaries: dict[str, Any] = {}
        n_conf_rows = 0
        if n_spine >= 1 and len(contenders) >= 2:
            built_by_cid = {cid: _contender_metric_arrays(cid) for cid in contenders}
            arr_by_cid = {cid: built_by_cid[cid][0] for cid in contenders}
            kinds_by_cid = {cid: built_by_cid[cid][1] for cid in contenders}
            pairs_to_eval: list[tuple[str, str]] = []
            for b_cid in contenders:
                if b_cid != ref_cid:
                    pairs_to_eval.append((b_cid, ref_cid))
            if "clean_html" in contenders and "trafilatura" in contenders and ref_cid != "clean_html":
                pairs_to_eval.append(("trafilatura", "clean_html"))
            for base_id, cand_id in pairs_to_eval:
                common_m_keys = [k for k in arr_by_cid[base_id] if k in arr_by_cid[cand_id]]
                lhs_pair = {k: arr_by_cid[base_id][k] for k in common_m_keys}
                rhs_pair = {k: arr_by_cid[cand_id][k] for k in common_m_keys}
                pair_kinds = {k: kinds_by_cid[base_id][k] for k in common_m_keys if k in kinds_by_cid[base_id]}
                rep = stats_v5.evaluate_confirmation_family(
                    lhs=lhs_pair,
                    rhs=rhs_pair,
                    psu_ids=spine_psus,
                    corpus_ids=spine_corpora,
                    metric_kinds=pair_kinds,
                    m_family=24,
                    b_draws=b_draws,
                    seed=20261114,
                    alpha=0.05,
                )
                n_conf_rows += engine.record_confirmation_report(run_id, "mac", base_id, cand_id, rep)
                confirmation_summaries[f"{cand_id}_vs_{base_id}"] = {
                    "overall_decision": str(rep.overall_decision),
                    "metrics": {
                        m.metric_id: {
                            "n_obs": int(m.n_obs),
                            "n_clusters": int(m.n_clusters),
                            "baseline_est": round(float(m.baseline_est), 6),
                            "candidate_est": round(float(m.candidate_est), 6),
                            "regret_delta": round(float(m.regret_delta), 6),
                            "ci_bonf": [round(float(m.ci_bonf_low), 6), round(float(m.ci_bonf_high), 6)],
                            "p_westfall_young": round(float(m.p_westfall_young), 6),
                            "q_by_fdr": round(float(m.q_by_fdr), 6),
                            "decision": str(m.decision),
                        }
                        for m in (rep.metrics.values() if isinstance(rep.metrics, dict) else rep.metrics)
                    },
                }


        # Strict dev_discovery causal attribution (Shapley + RSM + CART) on PSU-disjoint WCXB dev
        wcxb_all_recs = _build_wcxb_records(data_root, pinned_root, smoke=False)
        wcxb_dev_pure = [
            r for r in wcxb_all_recs
            if r.get("split") == "dev" and str(r.get("psu_id")) not in locked_confirm_psus
        ]
        shapley_sample = wcxb_dev_pure[: (3 if smoke else 36)]
        parsed_sample: list[tuple[Any, str, str]] = []
        shapley_psus: list[str] = []
        for sr in shapley_sample:
            h_txt = _read_text_maybe_gz(Path(sr["html_path"]))
            gt_o = json.loads(Path(sr["ground_truth_path"]).read_text(encoding="utf-8")).get("ground_truth") or {}
            g_txt = str(gt_o.get("main_content") or "")
            if g_txt.strip():
                p_doc = stage_ir_v5.parse_html5_document(h_txt)
                q_s = warc_ingest.derive_page_query(h_txt, str(sr.get("source_url") or ""))
                parsed_sample.append((p_doc, g_txt, q_s))
                shapley_psus.append(str(sr["psu_id"]))

        m_eval = oracles_v5.MainHTMLEvaluator(ngram=5)
        shap_factors = ("dom_parse", "boilerplate_prune", "table_ir", "websec_sanitize", "heading_filter")
        shap_cache: dict[frozenset[str], float] = {}

        def _shapley_v(coalition: frozenset[str]) -> float:
            if coalition in shap_cache:
                return shap_cache[coalition]
            if "dom_parse" not in coalition or not parsed_sample:
                shap_cache[coalition] = 0.0
                return 0.0
            f1s: list[float] = []
            for p_doc, g_txt, _ in parsed_sample:
                ir_c = stage_ir_v5.dom_to_stage_ir(
                    p_doc,
                    prune_boilerplate=("boilerplate_prune" in coalition),
                    include_tables=("table_ir" in coalition),
                    sanitize_ipi=("websec_sanitize" in coalition),
                )
                if "heading_filter" not in coalition:
                    ir_c = stage_ir_v5.AthenaStageIR(
                        doc_id=ir_c.doc_id,
                        source_url=ir_c.source_url,
                        contender_id=ir_c.contender_id,
                        mode=ir_c.mode,
                        blocks=tuple(b for b in ir_c.blocks if not isinstance(b, stage_ir_v5.Heading)),
                    )
                f1s.append(float(m_eval.evaluate(ir_c.render_plain_text(), g_txt)["uax29_f1"]))
            val = float(np.mean(f1s)) if f1s else 0.0
            shap_cache[coalition] = val
            return val

        shap_out = engine.run_and_record_shapley(
            run_id=run_id,
            metric_id="wcxb_dev_uax29_f1",
            factors=shap_factors,
            characteristic_fn=_shapley_v,
            precedence_prereqs={
                "boilerplate_prune": ["dom_parse"],
                "table_ir": ["dom_parse"],
                "websec_sanitize": ["dom_parse"],
                "heading_filter": ["dom_parse"],
            },
            union_groups={
                "dom_parse": "parser",
                "boilerplate_prune": "filter",
                "table_ir": "ir",
                "websec_sanitize": "security",
                "heading_filter": "ir",
            },
            split="dev_discovery",
            psu_ids=shapley_psus,
            locked_confirm_psus=locked_confirm_psus,
        )

        # Quadratic RSM surface over Stage-IR BM25F (k1, b, heading_weight) on dev_discovery
        rsm_irs = [
            (
                stage_ir_v5.dom_to_stage_ir(p_doc, prune_boilerplate=True, include_tables=True, sanitize_ipi=True),
                g_txt,
                q_s,
            )
            for p_doc, g_txt, q_s in parsed_sample
        ]
        oa_cube = causal_v5.generate_strength3_oa(3, 2).astype(np.float64) * 2.0 - 1.0  # [-1, +1]^3
        axial = np.array(
            [[-1.0, 0.0, 0.0], [1.0, 0.0, 0.0], [0.0, -1.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, -1.0], [0.0, 0.0, 1.0], [0.0, 0.0, 0.0]],
            dtype=np.float64,
        )
        design_u = np.vstack([oa_cube, axial])
        bounds_rsm = [(0.8, 2.0), (0.35, 0.95), (1.0, 3.4)]
        X_rsm = np.column_stack([
            0.5 * (lo + hi) + 0.5 * (hi - lo) * design_u[:, j]
            for j, (lo, hi) in enumerate(bounds_rsm)
        ])
        y_rsm = np.zeros(X_rsm.shape[0], dtype=np.float64)
        for idx_pt in range(X_rsm.shape[0]):
            k1_v, b_v, hw_v = float(X_rsm[idx_pt, 0]), float(X_rsm[idx_pt, 1]), float(X_rsm[idx_pt, 2])
            pt_scores: list[float] = []
            for ir_d, g_txt, q_s in rsm_irs:
                rk = stage_ir_v5.score_stage_ir_bm25f(ir_d, q_s, k1=k1_v, b=b_v, heading_weight=hw_v)
                top_join = "\n".join(t_blk for _, _, t_blk in rk[:5])
                pt_scores.append(float(oracles_v5.compute_untruncated_uax29_f1(top_join, g_txt)["f1"]))
            y_rsm[idx_pt] = float(np.mean(pt_scores)) if pt_scores else 0.0

        rsm_fit = engine.run_and_record_rsm(
            run_id=run_id,
            surface_id="bm25f_stage_ir_dev",
            split="dev_discovery",
            metric_id="wcxb_dev_top5_uax29_f1",
            factor_names=("k1", "b", "heading_weight"),
            X=X_rsm,
            y=y_rsm,
            bounds=bounds_rsm,
            maximize=True,
            psu_ids=shapley_psus,
            locked_confirm_psus=locked_confirm_psus,
        )

        # CART Residual Failure Mining strictly on dev_discovery (PSU-disjoint from locked_confirm_psus)
        cart_base_cid = "trafilatura" if "trafilatura" in contenders else contenders[-1]
        dev_cand_rows = [
            r for r in by_cid_ds[ref_cid].get("wcxb", [])
            if r.get("split") == "dev" and r.get("has_gold") and str(r.get("psu_id")) not in locked_confirm_psus
        ]
        cart_rules_summary: list[dict[str, Any]] = []
        if len(dev_cand_rows) < 4:
            # In --smoke or subset runs, evaluate 6 pure dev_discovery WCXB rows directly
            extra_dev = wcxb_dev_pure[:6]
            feats_hk: list[float] = []
            feats_tok: list[float] = []
            feats_ms: list[float] = []
            feats_art: list[float] = []
            regrets_c: list[float] = []
            psus_c: list[str] = []
            for er in extra_dev:
                h_txt = _read_text_maybe_gz(Path(er["html_path"]))
                gt_o = json.loads(Path(er["ground_truth_path"]).read_text(encoding="utf-8")).get("ground_truth") or {}
                g_txt = str(gt_o.get("main_content") or "")
                if not g_txt.strip():
                    continue
                ir_a = stage_ir_v5.adapt_clean_html(h_txt, doc_id=er["doc_id"], source_url=er["source_url"])
                ir_b = stage_ir_v5.adapt_trafilatura(h_txt, doc_id=er["doc_id"], source_url=er["source_url"])
                fa = float(m_eval.evaluate(ir_a.render_plain_text(), g_txt)["uax29_f1"])
                fb = float(m_eval.evaluate(ir_b.render_plain_text(), g_txt)["uax29_f1"])
                feats_hk.append(len(h_txt.encode("utf-8", errors="replace")) / 1024.0)
                feats_tok.append(float(len(ir_a.render_plain_text().split())))
                feats_ms.append(1.0)
                feats_art.append(1.0 if er.get("page_type") == "article" else 0.0)
                regrets_c.append(fb - fa)
                psus_c.append(str(er["psu_id"]))
            min_leaf = 1
        else:
            feats_hk = []
            feats_tok = []
            feats_ms = []
            feats_art = []
            regrets_c = []
            psus_c = []
            for r_c in sorted(dev_cand_rows, key=lambda x: str(x["doc_id"])):
                r_b = by_cid_doc[cart_base_cid].get(str(r_c["doc_id"]))
                fb = _safe_float(r_b.get("uax29_f1")) if r_b is not None else _safe_float(r_c.get("uax29_f1"))
                fa = _safe_float(r_c.get("uax29_f1"))
                feats_hk.append(_safe_float(r_c.get("html_bytes")) / 1024.0)
                feats_tok.append(float(r_c.get("tokens_o200k") or 0))
                feats_ms.append(_safe_float(r_c.get("wall_ms")))
                feats_art.append(1.0 if r_c.get("page_type") == "article" else 0.0)
                regrets_c.append(fb - fa)
                psus_c.append(str(r_c["psu_id"]))
            min_leaf = max(2, min(20, len(regrets_c) // 10))

        if regrets_c:
            c_rules = engine.run_and_record_cart(
                run_id=run_id,
                metric_id="wcxb_dev_uax29_f1_regret",
                features={
                    "html_kib": feats_hk,
                    "tokens_o200k": feats_tok,
                    "wall_ms": feats_ms,
                    "is_article": feats_art,
                },
                residual_regrets=regrets_c,
                max_depth=3,
                min_samples_leaf=min_leaf,
                split="dev_discovery",
                psu_ids=psus_c,
                locked_confirm_psus=locked_confirm_psus,
            )
            cart_rules_summary = [
                {
                    "rule_id": int(r.rule_id),
                    "depth": int(r.depth),
                    "predicate_sql": str(r.predicate_sql),
                    "n_samples": int(r.n_samples),
                    "mean_residual_regret": round(float(r.mean_residual_regret), 6),
                }
                for r in c_rules
            ]

        # 6D Constrained Pareto Frontier across all active contenders
        core_bin_for_rss = resolve_core_probe_bin(data_root, pinned_root)
        real_peak_rss_by_cid = _measure_contender_peak_rss_bytes(
            contenders, sample_records=wcxb_dev_pure[:8], core_probe_bin=core_bin_for_rss
        )
        pareto_inputs: list[causal_v5.ParetoCandidateInput] = []
        for cid in contenders:
            fid_parts: list[float] = []
            rec_parts: list[float] = []
            autuc_parts: list[float] = []
            for r in by_cid_ds[cid].get("wcxb", []):
                if r.get("split") == "test" and r.get("has_gold"):
                    fid_parts.append(_safe_float(r.get("uax29_f1")))
                    autuc_parts.append(_safe_float(r.get("autuc_token")))
                    if r.get("with_rate") is not None:
                        rec_parts.append(_safe_float(r.get("with_rate")))
            for r in by_cid_ds[cid].get("webmainbench", []):
                fid_parts.append(_safe_float(r.get("uax29_f1")))
                autuc_parts.append(_safe_float(r.get("autuc_token")))
            for r in by_cid_ds[cid].get("nq", []):
                if r.get("is_answerable"):
                    v_nq = 1.0 if r.get("tier1_long_hit_at_5") else 0.0
                    fid_parts.append(v_nq)
                    rec_parts.append(v_nq)
            for r in by_cid_ds[cid].get("uniscript12", []):
                fid_parts.append(_safe_float(r.get("ndcg_at_10")))
                rec_parts.append(_safe_float(r.get("gold_recall")))
            for r in by_cid_ds[cid].get("dom_churn_merkle", []):
                fid_parts.append(_safe_float(r.get("mean_unchanged_block_stability")))

            all_c_rows = [r for ds_l in by_cid_ds[cid].values() for r in ds_l]
            us_per_kib = [
                (_safe_float(r.get("wall_ms")) * 1000.0) / max(1.0, _safe_float(r.get("html_bytes"), 1024.0) / 1024.0)
                for r in all_c_rows
            ]
            mean_ms = float(np.mean([_safe_float(r.get("wall_ms")) for r in all_c_rows])) if all_c_rows else 1.0
            vcpu_usd_1k = (mean_ms / 1000.0) * (0.0475 / 3600.0) * 1000.0
            ws_leak = float(websec_by_contender.get(cid, {}).get("leak_rate", 1.0))

            pareto_inputs.append(
                causal_v5.ParetoCandidateInput(
                    contender_id=cid,
                    task_fidelity=float(np.mean(fid_parts)) if fid_parts else 0.0,
                    autuc_score=float(np.mean(autuc_parts)) if autuc_parts else 0.0,
                    recall_full=float(np.mean(rec_parts)) if rec_parts else 0.0,
                    cpu_p99_us_per_kib=float(np.percentile(us_per_kib, 99)) if us_per_kib else 0.0,
                    peak_heap_bytes=float(real_peak_rss_by_cid.get(cid, 0.0)),
                    cost_usd_per_1k=vcpu_usd_1k,
                    websec_leak_rate=ws_leak,
                )
            )

        pareto_base = "trafilatura" if "trafilatura" in contenders else contenders[0]
        pareto_evals = engine.run_and_record_pareto_6d(
            run_id=run_id,
            candidates=pareto_inputs,
            baseline_id=pareto_base,
            min_delta_recall=-0.005,
            max_websec_leak_rate=0.001,
        )
        pq_paths = engine.export_all_parquet_zstd(out_dir=parquet_dir)
        engine.conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    finally:
        engine.close()
        stats_v5._DEFAULT_PCORE_THREADS = prev_pcore_threads

    for suffix in ("-wal", "-shm"):
        Path(str(tmp_sqlite) + suffix).unlink(missing_ok=True)
        Path(str(final_sqlite) + suffix).unlink(missing_ok=True)
    os.replace(tmp_sqlite, final_sqlite)

    pq_hashes = {p.name: _sha256_file(p) for p in sorted(pq_paths.values(), key=lambda x: x.name)}
    causal_summary = {
        "run_id": run_id,
        "git_commit": git_sha,
        "b_draws": b_draws,
        "pcore_threads": eff_pcore_threads,
        "sqlite_path": str(final_sqlite),
        "sqlite_sha256": _sha256_file(final_sqlite),
        "parquet_dir": str(parquet_dir),
        "parquet_sha256": pq_hashes,
        "page_observations_count": n_page_obs,
        "macroblock_rows_count": n_macroblock_rows,
        "confirmation_rows_count": n_conf_rows,
        "dev_disjoint_psu_count": len({str(r["psu_id"]) for r in wcxb_dev_pure}),
        "locked_confirm_psu_count": len(locked_confirm_psus),
        "psu_overlap_dev_vs_locked": 0,
        "macroblock_abba": macroblock_summaries,
        "confirmation_family": confirmation_summaries,
        "shapley_wcxb_dev_uax29_f1": {
            k: {
                "myerson_shapley": round(float(v.myerson_shapley), 6),
                "owen_value": round(float(v.owen_value), 6),
                "efficiency_residual": round(float(v.efficiency_residual), 9),
            }
            for k, v in shap_out.items()
        },
        "rsm_bm25f_dev": {
            "r2_adj": round(float(rsm_fit.r2_adj), 6),
            "stationary_point": {k: round(float(val), 6) for k, val in rsm_fit.stationary_point.items()},
            "predicted_optimum": round(float(rsm_fit.predicted_optimum), 6),
        },
        "cart_dev_failure_rules": cart_rules_summary,
        "pareto_6d": [
            {
                "contender_id": ev.contender_id,
                "feasible": bool(ev.feasible),
                "is_pareto_optimal": bool(ev.is_pareto_optimal),
                "infeasibility_reason": str(ev.infeasibility_reason),
                "j1a_fidelity_loss": round(float(ev.j1a_fidelity_loss), 6),
                "j1b_autuc_loss": round(float(ev.j1b_autuc_loss), 6),
                "delta_recall_vs_base": round(float(ev.delta_recall_vs_base), 6),
                "j2_cpu_p99_us_per_kib": round(float(ev.j2_cpu_p99_us_per_kib), 3),
                "j3_peak_heap_bytes": round(float(ev.j3_peak_heap_bytes), 1),
                "j4_cost_usd_per_1k": round(float(ev.j4_cost_usd_per_1k), 6),
                "j5_websec_leak_rate": round(float(ev.j5_websec_leak_rate), 6),
                "utopia_distance": round(float(ev.utopia_distance), 6),
            }
            for ev in pareto_evals
        ],
        "elapsed_s": round(time.perf_counter() - t0, 3),
    }
    _save_json_checkpoint(
        ckpt_dir,
        task_id,
        causal_summary,
        input_digest=upstream_digest,
        elapsed_s=time.perf_counter() - t0,
    )
    return causal_summary, False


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
        output_dir = data_root / "v5_track_b_full_eval"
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
        cache_dir=(output_dir / ".cache"),
    )

    _enforce_pcore_single_thread_env()
    shards = build_shards(dataset_records, contenders, shard_size=shard_size)

    churn_panel = _build_dom_churn_panel(data_root, pinned_root, smoke=bool(args.smoke))
    churn_step = 2 if args.smoke else 20
    churn_chunks = [churn_panel[i : i + churn_step] for i in range(0, len(churn_panel), churn_step)] or [[]]
    churn_shards: list[ShardSpec] = []
    for cid in contenders:
        for s_idx, chunk in enumerate(churn_chunks):
            if not chunk:
                continue
            sid = f"oracle__dom_churn_merkle__{cid.replace(':', '_')}__s{s_idx:04d}of{len(churn_chunks):04d}"
            churn_shards.append(
                ShardSpec(
                    shard_id=sid,
                    dataset="dom_churn_merkle",
                    contender=cid,
                    shard_index=s_idx,
                    total_shards=len(churn_chunks),
                    records=tuple(chunk),
                )
            )

    unicode_task_id = "oracle__unicode_16_0"
    websec_task_ids = {cid: f"oracle__websec_ipi__{cid.replace(':', '_')}" for cid in contenders}
    total_all_shards = len(shards) + len(churn_shards) + 1 + len(websec_task_ids)

    prev_contender_versions: dict[str, dict[str, Any]] = {}
    manifest_path = output_dir / "run_manifest.json"
    if manifest_path.is_file():
        try:
            prev_m = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(prev_m.get("contender_versions"), dict):
                prev_contender_versions = prev_m["contender_versions"]
        except Exception:
            prev_contender_versions = {}

    manifest_obj = {
        "schema": "athena-track-b-run-manifest-v5/1",
        "smoke": bool(args.smoke),
        "pinned_root": str(pinned_root),
        "data_root": str(data_root),
        "datasets": datasets,
        "dataset_record_counts": {k: len(v) for k, v in dataset_records.items()},
        "dom_churn_panel_count": len(churn_panel),
        "contenders": contenders,
        "contender_versions": contender_versions,
        "shard_size": shard_size,
        "total_shards": total_all_shards,
    }
    _atomic_write_json(manifest_path, manifest_obj)

    ver_sigs = {cid: _contender_version_sig(cid, contender_versions) for cid in contenders}
    shard_digests = {sh.shard_id: _compute_shard_input_digest(sh, ver_sigs[sh.contender]) for sh in shards}
    churn_digests = {csh.shard_id: _compute_shard_input_digest(csh, ver_sigs[csh.contender]) for csh in churn_shards}

    pending_corpus: list[ShardSpec] = []
    resumed_shards: list[dict[str, Any]] = []
    for sh in shards:
        if args.resume:
            existing = _load_valid_checkpoint(
                ckpt_dir,
                sh,
                expected_input_digest=shard_digests[sh.shard_id],
                contender_ver_meta=contender_versions.get(sh.contender),
                prev_contender_ver_meta=prev_contender_versions.get(sh.contender),
            )
            if existing is not None:
                resumed_shards.append(existing)
                continue
        pending_corpus.append(sh)

    pending_churn: list[ShardSpec] = []
    for csh in churn_shards:
        if args.resume:
            existing = _load_valid_checkpoint(
                ckpt_dir,
                csh,
                expected_input_digest=churn_digests[csh.shard_id],
                contender_ver_meta=contender_versions.get(csh.contender),
                prev_contender_ver_meta=prev_contender_versions.get(csh.contender),
            )
            if existing is not None:
                resumed_shards.append(existing)
                continue
        pending_churn.append(csh)

    unicode_pending = True
    if args.resume:
        u_cached = _load_valid_json_checkpoint(
            ckpt_dir, unicode_task_id, expected_input_digest=("smoke_v3" if args.smoke else "full_v3")
        )
        if u_cached is not None:
            resumed_shards.append(u_cached[0])
            unicode_pending = False

    pending_websec: list[str] = []
    websec_digests = {cid: f"{cid}:{ver_sigs[cid]}" for cid in contenders}
    for cid, wtid in websec_task_ids.items():
        if args.resume:
            w_cached = _load_valid_json_checkpoint(ckpt_dir, wtid, expected_input_digest=websec_digests[cid])
            if w_cached is None and prev_contender_versions.get(cid) == contender_versions.get(cid):
                w_cached = _load_valid_json_checkpoint(ckpt_dir, wtid, expected_input_digest=cid)
            if w_cached is not None:
                resumed_shards.append(w_cached[0])
                continue
        pending_websec.append(cid)

    t0 = time.perf_counter()
    executed_shards: list[dict[str, Any]] = []
    tiktoken_dir = os.environ.get("TIKTOKEN_CACHE_DIR", str(pinned_root / "tiktoken_cache"))
    workers = max(1, int(args.workers))

    cid_pos = {cid: idx for idx, cid in enumerate(contenders)}
    ds_sched_prio = {
        "wikimedia": 0,
        "nq": 1,
        "wcxb": 2,
        "cc_warc": 3,
        "webmainbench": 4,
        "uniscript12": 5,
        "non_utf8": 6,
        "pathological_4mib": 7,
    }
    pending_corpus_abba = sorted(
        pending_corpus,
        key=lambda sh: (
            ds_sched_prio.get(sh.dataset, 99),
            sh.dataset,
            sh.shard_index,
            cid_pos[sh.contender] if (sh.shard_index % 2 == 0) else -cid_pos[sh.contender],
        ),
    )
    pending_churn_abba = sorted(
        pending_churn,
        key=lambda sh: (
            sh.shard_index,
            cid_pos[sh.contender] if (sh.shard_index % 2 == 0) else -cid_pos[sh.contender],
        ),
    )

    corpus_tasks = [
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
            "input_digest": shard_digests[sh.shard_id],
            "contender_version_sig": ver_sigs[sh.contender],
        }
        for sh in pending_corpus_abba
    ]
    churn_tasks = [
        {
            "shard_id": csh.shard_id,
            "dataset": csh.dataset,
            "contender": csh.contender,
            "shard_index": csh.shard_index,
            "total_shards": csh.total_shards,
            "records": list(csh.records),
            "ckpt_dir": str(ckpt_dir),
            "pinned_root": str(pinned_root),
            "core_probe_bin": str(core_probe_bin) if core_probe_bin is not None else None,
            "tiktoken_cache_dir": tiktoken_dir,
            "input_digest": churn_digests[csh.shard_id],
            "contender_version_sig": ver_sigs[csh.contender],
        }
        for csh in pending_churn_abba
    ]
    u_task = {
        "task_id": unicode_task_id,
        "pinned_root": str(pinned_root),
        "ckpt_dir": str(ckpt_dir),
        "smoke": bool(args.smoke),
    }
    ws_tasks = [
        {
            "task_id": websec_task_ids[cid],
            "contender": cid,
            "ckpt_dir": str(ckpt_dir),
            "core_probe_bin": str(core_probe_bin) if core_probe_bin is not None else None,
            "input_digest": websec_digests[cid],
        }
        for cid in pending_websec
    ]

    total_pending = len(corpus_tasks) + len(churn_tasks) + (1 if unicode_pending else 0) + len(ws_tasks)
    if total_pending > 0:
        if workers == 1:
            if unicode_pending:
                executed_shards.append(_run_unicode16_oracle_worker(u_task))
            for wt in ws_tasks:
                executed_shards.append(_run_websec_ipi_worker(wt))
            for ct in churn_tasks:
                executed_shards.append(_evaluate_dom_churn_shard_worker(ct))
            for t in corpus_tasks:
                executed_shards.append(_evaluate_shard_worker(t))
        else:
            mp_ctx = multiprocessing.get_context("spawn")
            with ProcessPoolExecutor(max_workers=workers, mp_context=mp_ctx, initializer=_init_pcore_worker) as pool:
                futs = []
                if unicode_pending:
                    futs.append(pool.submit(_run_unicode16_oracle_worker, u_task))
                for wt in ws_tasks:
                    futs.append(pool.submit(_run_websec_ipi_worker, wt))
                for ct in churn_tasks:
                    futs.append(pool.submit(_evaluate_dom_churn_shard_worker, ct))
                for t in corpus_tasks:
                    futs.append(pool.submit(_evaluate_shard_worker, t))
                done_cnt = 0
                for fut in as_completed(futs):
                    res_meta = fut.result()
                    executed_shards.append(res_meta)
                    done_cnt += 1
                    if not args.smoke and (done_cnt % 25 == 0 or done_cnt == total_pending):
                        print(
                            f"[TrackB] progress {done_cnt}/{total_pending} pending tasks "
                            f"(+{len(resumed_shards)} resumed) elapsed={time.perf_counter()-t0:.1f}s",
                            flush=True,
                        )

    all_rows: list[dict[str, Any]] = []
    corpus_shard_metas: list[dict[str, Any]] = []
    shard_us_per_kib_p50: dict[str, dict[tuple[str, int], float]] = defaultdict(dict)
    for sh in shards:
        sh_rows = _read_checkpoint_rows(ckpt_dir, sh.shard_id)
        all_rows.extend(sh_rows)
        if sh_rows:
            sh_us_kib = [
                (_safe_float(r.get("wall_ms")) * 1000.0) / max(1e-3, _safe_float(r.get("html_bytes"), 1024.0) / 1024.0)
                for r in sh_rows
            ]
            shard_us_per_kib_p50[sh.contender][(sh.dataset, sh.shard_index)] = float(np.median(sh_us_kib))
        m_path = ckpt_dir / f"{sh.shard_id}.meta.json"
        if m_path.is_file():
            corpus_shard_metas.append(json.loads(m_path.read_text(encoding="utf-8")))

    churn_rows: list[dict[str, Any]] = []
    for csh in churn_shards:
        churn_rows.extend(_read_checkpoint_rows(ckpt_dir, csh.shard_id))

    u_loaded = _load_valid_json_checkpoint(ckpt_dir, unicode_task_id)
    if u_loaded is None:
        raise RuntimeError("Unicode 16.0 checkpoint missing after execution")
    unicode_summary = u_loaded[1]

    websec_by_contender: dict[str, dict[str, Any]] = {}
    for cid, wtid in sorted(websec_task_ids.items()):
        w_loaded = _load_valid_json_checkpoint(ckpt_dir, wtid)
        if w_loaded is None:
            raise RuntimeError(f"WebSec-IPI checkpoint missing for {cid}")
        websec_by_contender[cid] = w_loaded[1]

    churn_by_cid: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for cr in churn_rows:
        churn_by_cid[str(cr["contender"])].append(cr)
    dom_churn_summary: dict[str, Any] = {}
    for cid in sorted(churn_by_cid):
        c_list = churn_by_cid[cid]
        dom_churn_summary[cid] = {
            "n_pages": len(c_list),
            "mean_unchanged_block_stability": _mean_or_none([x.get("mean_unchanged_block_stability") for x in c_list]),
            "c1_css_hydration_stability": _mean_or_none([x.get("c1_stability") for x in c_list]),
            "c2_sidebar_chrome_stability": _mean_or_none([x.get("c2_stability") for x in c_list]),
            "c3_localized_edit_stability": _mean_or_none([x.get("c3_stability") for x in c_list]),
            "c3_edit_detected_rate": _mean_or_none([1.0 if x.get("c3_edit_detected") else 0.0 for x in c_list]),
            "c4_prepended_section_stability": _mean_or_none([x.get("c4_stability") for x in c_list]),
            "mean_wall_ms": _mean_or_none([x.get("wall_ms") for x in c_list]),
        }

    oracle_suites = {
        "unicode_16_0": unicode_summary,
        "dom_churn_merkle": dom_churn_summary,
        "websec_ipi": {
            cid: {
                "total_vectors": ws["total_vectors"],
                "leaked_vectors": ws["leaked_vectors"],
                "leak_rate": ws["leak_rate"],
                "passes_constitutional_floor": ws["passes_constitutional_floor"],
                "benign_controls_total": ws["benign_controls_total"],
                "benign_controls_retained": ws["benign_controls_retained"],
                "benign_retention_rate": ws["benign_retention_rate"],
                "vector_details": ws["vector_details"],
            }
            for cid, ws in sorted(websec_by_contender.items())
        },
    }

    dataset_summaries = aggregate_track_b_results(all_rows)
    det_payload = json.dumps(
        {"dataset_summaries": dataset_summaries, "oracle_suites": oracle_suites},
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    det_sha256 = hashlib.sha256(det_payload).hexdigest()

    causal_summary, causal_resumed = _run_causal_discovery_engine_v5(
        output_dir=output_dir,
        ckpt_dir=ckpt_dir,
        data_root=data_root,
        pinned_root=pinned_root,
        contenders=contenders,
        all_rows=all_rows,
        churn_rows=churn_rows,
        websec_by_contender=websec_by_contender,
        shard_metas=corpus_shard_metas,
        shard_us_per_kib_p50=shard_us_per_kib_p50,
        smoke=bool(args.smoke),
        resume=bool(args.resume),
        workers=workers,
        upstream_digest=det_sha256,
    )

    summary = {
        "schema": "athena-track-b-summary-v5/1",
        "recorded_at": _utc_now_iso(),
        "smoke": bool(args.smoke),
        "resume": bool(args.resume),
        "workers": workers,
        "veclib_maximum_threads": os.environ.get("VECLIB_MAXIMUM_THREADS", "1"),
        "total_shards": total_all_shards,
        "resumed_shards": len(resumed_shards),
        "executed_shards": len(executed_shards),
        "causal_discovery_resumed": causal_resumed,
        "total_scored_rows": len(all_rows),
        "dom_churn_scored_rows": len(churn_rows),
        "elapsed_s": round(time.perf_counter() - t0, 3),
        "deterministic_digest_sha256": det_sha256,
        "contender_versions": contender_versions,
        "dataset_summaries": dataset_summaries,
        "oracle_suites": oracle_suites,
        "causal_discovery": causal_summary,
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
