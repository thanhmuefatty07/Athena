#!/usr/bin/env python3
"""Persistent Unix-domain-socket SOTA HTML extraction worker for Athena-CloudBench v6.

Zero per-document fork/exec. Pre-imports all SOTA libraries once at startup and serves
length-prefixed binary frames:
    Frame = [u32_be meta_json_len][u32_be payload_len][meta_json_utf8][payload_bytes]

Dual-clock instrumentation:
    - worker_cpu_ns: CLOCK_THREAD_CPUTIME_ID strictly around parse+extract (excludes socket I/O).
    - worker_parse_wall_ns: monotonic perf_counter_ns strictly around parse+extract.
    - rss_bytes / uss_bytes: live resident and unique/footprint memory of this persistent worker.
    - pid / docs_served: proves warm persistent worker reuse (zero per-doc fork).
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import resource
import signal
import socket
import struct
import sys
import time
from typing import Any

MAX_FRAME_BYTES = 64 * 1024 * 1024
HEADER_STRUCT = struct.Struct("!II")

# Pre-import all SOTA libraries once at worker startup so import cost never leaks into per-doc timing.
AVAILABLE: dict[str, bool] = {}

try:
    import lxml.html as LH
    from lxml_html_clean import Cleaner as LxmlCleaner

    AVAILABLE["clean_html"] = True
except Exception:
    LH = None
    LxmlCleaner = None
    AVAILABLE["clean_html"] = False

try:
    import trafilatura

    AVAILABLE["trafilatura"] = True
except Exception:
    trafilatura = None
    AVAILABLE["trafilatura"] = False

try:
    from readability import Document as ReadabilityDocument

    AVAILABLE["readability-lxml"] = True
except Exception:
    ReadabilityDocument = None
    AVAILABLE["readability-lxml"] = False

try:
    import justext

    AVAILABLE["jusText"] = True
except Exception:
    justext = None
    AVAILABLE["jusText"] = False

try:
    from resiliparse.extract.html2text import extract_plain_text as resiliparse_extract_plain_text
    from resiliparse.parse.encoding import bytes_to_str as resiliparse_bytes_to_str
    from resiliparse.parse.encoding import detect_encoding as resiliparse_detect_encoding

    AVAILABLE["resiliparse"] = True
except Exception:
    resiliparse_extract_plain_text = None
    resiliparse_bytes_to_str = None
    resiliparse_detect_encoding = None
    AVAILABLE["resiliparse"] = False

try:
    from selectolax.lexbor import LexborHTMLParser

    AVAILABLE["selectolax"] = True
except Exception:
    LexborHTMLParser = None
    AVAILABLE["selectolax"] = False


_JUSTEXT_STOPLIST_CACHE: dict[str, frozenset[str]] = {}
_JUSTEXT_LANG_MAP = {
    "ar": "Arabic",
    "de": "German",
    "en": "English",
    "es": "Spanish",
    "fr": "French",
    "hi": "Hindi",
    "it": "Italian",
    "nl": "Dutch",
    "pl": "Polish",
    "pt": "Portuguese",
    "ru": "Russian",
    "tr": "Turkish",
    "uk": "Ukrainian",
    "vi": "Vietnamese",
}
_HTML_LANG_RE = re.compile(
    r"""<html\b[^>]*\b(?:xml:)?lang\s*=\s*["']?([a-zA-Z]{2,3})""",
    re.IGNORECASE,
)


def _get_justext_stoplist(lang_name: str) -> frozenset[str]:
    if lang_name in _JUSTEXT_STOPLIST_CACHE:
        return _JUSTEXT_STOPLIST_CACHE[lang_name]
    try:
        sl = frozenset(justext.get_stoplist(lang_name))
    except Exception:
        sl = frozenset(justext.get_stoplist("English"))
    _JUSTEXT_STOPLIST_CACHE[lang_name] = sl
    return sl


if AVAILABLE.get("jusText"):
    _get_justext_stoplist("English")

_LXML_CLEANER = (
    LxmlCleaner(
        scripts=True,
        javascript=True,
        comments=True,
        style=True,
        inline_style=False,
        links=True,
        meta=True,
        page_structure=False,
        processing_instructions=True,
        embedded=True,
        frames=True,
        forms=True,
        annoying_tags=False,
        remove_unknown_tags=False,
        safe_attrs_only=False,
        kill_tags=[
            "script",
            "style",
            "noscript",
            "svg",
            "canvas",
            "template",
            "iframe",
            "nav",
            "footer",
            "aside",
        ],
    )
    if LxmlCleaner is not None
    else None
)


def _read_rss_uss_bytes() -> tuple[int, int]:
    """Return (rss_bytes, uss_bytes) for the current worker process."""
    if sys.platform.startswith("linux"):
        try:
            rss_kib = 0
            priv_clean_kib = 0
            priv_dirty_kib = 0
            with open("/proc/self/smaps_rollup", "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("Rss:"):
                        rss_kib = int(line.split()[1])
                    elif line.startswith("Private_Clean:"):
                        priv_clean_kib = int(line.split()[1])
                    elif line.startswith("Private_Dirty:"):
                        priv_dirty_kib = int(line.split()[1])
            rss_b = rss_kib * 1024
            uss_b = (priv_clean_kib + priv_dirty_kib) * 1024
            if rss_b > 0:
                return rss_b, (uss_b if uss_b > 0 else rss_b)
        except Exception:
            pass
        ru_kib = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        b = ru_kib * 1024
        return b, b

    if sys.platform == "darwin":
        try:
            class _TaskVmInfo(ctypes.Structure):
                _fields_ = [
                    ("virtual_size", ctypes.c_uint64),
                    ("region_count", ctypes.c_int32),
                    ("page_size", ctypes.c_int32),
                    ("resident_size", ctypes.c_uint64),
                    ("resident_size_peak", ctypes.c_uint64),
                    ("device", ctypes.c_uint64),
                    ("device_peak", ctypes.c_uint64),
                    ("internal", ctypes.c_uint64),
                    ("internal_peak", ctypes.c_uint64),
                    ("external", ctypes.c_uint64),
                    ("external_peak", ctypes.c_uint64),
                    ("reusable", ctypes.c_uint64),
                    ("reusable_peak", ctypes.c_uint64),
                    ("purgeable_volatile_pmap", ctypes.c_uint64),
                    ("purgeable_volatile_resident", ctypes.c_uint64),
                    ("purgeable_volatile_virtual", ctypes.c_uint64),
                    ("compressed", ctypes.c_uint64),
                    ("compressed_peak", ctypes.c_uint64),
                    ("compressed_lifetime", ctypes.c_uint64),
                    ("phys_footprint", ctypes.c_uint64),
                ]

            libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            mach_task_self = libc.mach_task_self
            mach_task_self.restype = ctypes.c_uint32
            task_info = libc.task_info
            task_info.argtypes = [
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_uint32),
            ]
            task_info.restype = ctypes.c_int32

            task_vm_info = 22
            info = _TaskVmInfo()
            count = ctypes.c_uint32(ctypes.sizeof(info) // ctypes.sizeof(ctypes.c_uint32))
            kr = task_info(mach_task_self(), task_vm_info, ctypes.byref(info), ctypes.byref(count))
            if kr == 0:
                rss = int(info.resident_size)
                uss = int(info.phys_footprint) if info.phys_footprint > 0 else int(info.internal)
                if rss > 0 or uss > 0:
                    return max(rss, uss), (uss if uss > 0 else rss)
        except Exception:
            pass
        ru_bytes = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        return ru_bytes, ru_bytes

    ru = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return ru, ru


def _decode_bytes(raw: bytes, declared_charset: str) -> str:
    if not raw:
        return ""
    cs = (declared_charset or "").strip()
    if cs and cs.lower() not in ("utf-8", "utf8", "unknown"):
        try:
            return raw.decode(cs, errors="replace")
        except LookupError:
            pass
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        if resiliparse_detect_encoding is not None and resiliparse_bytes_to_str is not None:
            enc = resiliparse_detect_encoding(raw) or "utf-8"
            return resiliparse_bytes_to_str(raw, enc, errors="replace")
        return raw.decode("utf-8", errors="replace")


def _normalize_whitespace(text: str) -> str:
    lines = [" ".join(line.split()) for line in text.splitlines()]
    return "\n".join(line for line in lines if line)


def _extract_clean_html(_raw: bytes, html_str: str, _url: str) -> str:
    if LH is None or _LXML_CLEANER is None:
        raise RuntimeError("clean_html (lxml + lxml_html_clean) not available")
    if not html_str.strip():
        return ""
    doc = LH.fromstring(html_str)
    cleaned = _LXML_CLEANER.clean_html(doc)
    for hidden in cleaned.xpath("//*[@hidden or @aria-hidden='true']"):
        parent = hidden.getparent()
        if parent is not None:
            parent.remove(hidden)
    return _normalize_whitespace(cleaned.text_content())


def _extract_trafilatura(_raw: bytes, html_str: str, url: str) -> str:
    if trafilatura is None:
        raise RuntimeError("trafilatura not available")
    if not html_str.strip():
        return ""
    out = trafilatura.extract(
        html_str,
        url=url or None,
        include_tables=True,
        include_comments=False,
        deduplicate=False,
    )
    return _normalize_whitespace(out or "")


def _extract_readability(_raw: bytes, html_str: str, url: str) -> str:
    if ReadabilityDocument is None or LH is None:
        raise RuntimeError("readability-lxml not available")
    if not html_str.strip():
        return ""
    summary_html = ReadabilityDocument(html_str, url=url or None).summary(html_partial=True)
    if not summary_html or not summary_html.strip():
        return ""
    frag = LH.fromstring(f"<div>{summary_html}</div>")
    return _normalize_whitespace(frag.text_content())


def _extract_justext(_raw: bytes, html_str: str, _url: str) -> str:
    if justext is None:
        raise RuntimeError("jusText not available")
    if not html_str.strip():
        return ""
    lang = "English"
    m = _HTML_LANG_RE.search(html_str[:4096])
    if m:
        code = m.group(1).lower()
        lang = _JUSTEXT_LANG_MAP.get(code, "English")
    stoplist = _get_justext_stoplist(lang)
    paragraphs = justext.justext(html_str.encode("utf-8", errors="replace"), stoplist)
    good = [p.text.strip() for p in paragraphs if not p.is_boilerplate and p.text and p.text.strip()]
    if not good:
        good = [
            p.text.strip()
            for p in paragraphs
            if p.cf_class in ("good", "neargood") and p.text and p.text.strip()
        ]
    return "\n".join(good)


def _extract_resiliparse(_raw: bytes, html_str: str, _url: str) -> str:
    if resiliparse_extract_plain_text is None:
        raise RuntimeError("resiliparse not available")
    if not html_str.strip():
        return ""
    txt = resiliparse_extract_plain_text(
        html_str,
        main_content=True,
        preserve_formatting=True,
        alt_texts=False,
        links=False,
        comments=False,
    )
    return _normalize_whitespace(txt or "")


def _extract_selectolax(_raw: bytes, html_str: str, _url: str) -> str:
    if LexborHTMLParser is None:
        raise RuntimeError("selectolax (lexbor) not available")
    if not html_str.strip():
        return ""
    tree = LexborHTMLParser(html_str)
    tree.strip_tags(
        ["script", "style", "noscript", "svg", "canvas", "template", "nav", "footer", "aside"]
    )
    root = tree.body if tree.body is not None else tree.root
    if root is None:
        return ""
    return _normalize_whitespace(root.text(separator="\n", strip=True))


CONTENDER_DISPATCH = {
    "clean_html": _extract_clean_html,
    "trafilatura": _extract_trafilatura,
    "readability-lxml": _extract_readability,
    "readability": _extract_readability,
    "justext": _extract_justext,
    "jusText": _extract_justext,
    "resiliparse": _extract_resiliparse,
    "selectolax": _extract_selectolax,
}


def _recv_exact(conn: socket.socket, n: int) -> bytes | None:
    if n == 0:
        return b""
    buf = bytearray(n)
    view = memoryview(buf)
    got = 0
    while got < n:
        chunk = conn.recv(n - got)
        if not chunk:
            return None
        view[got : got + len(chunk)] = chunk
        got += len(chunk)
    return bytes(buf)


def _read_frame(conn: socket.socket) -> tuple[dict[str, Any], bytes] | None:
    hdr = _recv_exact(conn, HEADER_STRUCT.size)
    if hdr is None:
        return None
    meta_len, payload_len = HEADER_STRUCT.unpack(hdr)
    if (
        meta_len > MAX_FRAME_BYTES
        or payload_len > MAX_FRAME_BYTES
        or (meta_len + payload_len) > MAX_FRAME_BYTES
    ):
        raise ValueError(f"Frame exceeds MAX_FRAME_BYTES: meta={meta_len} payload={payload_len}")
    meta_bytes = _recv_exact(conn, meta_len)
    if meta_bytes is None:
        return None
    payload = _recv_exact(conn, payload_len)
    if payload is None:
        return None
    meta = json.loads(meta_bytes.decode("utf-8"))
    return meta, payload


def _write_frame(conn: socket.socket, meta: dict[str, Any], payload: bytes) -> None:
    meta_bytes = json.dumps(meta, separators=(",", ":")).encode("utf-8")
    hdr = HEADER_STRUCT.pack(len(meta_bytes), len(payload))
    conn.sendall(hdr)
    if meta_bytes:
        conn.sendall(meta_bytes)
    if payload:
        conn.sendall(payload)


def serve(socket_path: str) -> int:
    if os.path.exists(socket_path):
        os.unlink(socket_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(socket_path)
    srv.listen(16)

    stop_requested = False
    docs_served = 0
    pid = os.getpid()

    def _on_signal(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    try:
        while not stop_requested:
            try:
                conn, _ = srv.accept()
            except OSError:
                if stop_requested:
                    break
                raise
            with conn:
                while not stop_requested:
                    frame = _read_frame(conn)
                    if frame is None:
                        break
                    meta, payload = frame
                    cmd = meta.get("cmd", "")
                    req_id = meta.get("request_id", 0)
                    if cmd == "ping":
                        rss_b, uss_b = _read_rss_uss_bytes()
                        _write_frame(
                            conn,
                            {
                                "ok": True,
                                "request_id": req_id,
                                "pid": pid,
                                "docs_served": docs_served,
                                "available_contenders": sorted(k for k, v in AVAILABLE.items() if v),
                                "rss_bytes": rss_b,
                                "uss_bytes": uss_b,
                            },
                            b"",
                        )
                    elif cmd == "shutdown":
                        rss_b, uss_b = _read_rss_uss_bytes()
                        _write_frame(
                            conn,
                            {
                                "ok": True,
                                "request_id": req_id,
                                "pid": pid,
                                "docs_served": docs_served,
                                "rss_bytes": rss_b,
                                "uss_bytes": uss_b,
                            },
                            b"",
                        )
                        stop_requested = True
                        break
                    elif cmd == "extract":
                        contender = str(meta.get("contender", ""))
                        url = str(meta.get("url", ""))
                        charset = str(meta.get("charset", "utf-8"))
                        ipc_delay_ms = float(meta.get("artificial_ipc_delay_ms", 0.0) or 0.0)
                        fn = CONTENDER_DISPATCH.get(contender)
                        if fn is None:
                            rss_b, uss_b = _read_rss_uss_bytes()
                            _write_frame(
                                conn,
                                {
                                    "ok": False,
                                    "request_id": req_id,
                                    "pid": pid,
                                    "docs_served": docs_served,
                                    "worker_cpu_ns": 0,
                                    "worker_parse_wall_ns": 0,
                                    "rss_bytes": rss_b,
                                    "uss_bytes": uss_b,
                                    "error": f"unknown contender: {contender}",
                                },
                                b"",
                            )
                            continue
                        try:
                            # Measure strictly parse+extract inside CLOCK_THREAD_CPUTIME_ID.
                            t0_cpu = time.clock_gettime_ns(time.CLOCK_THREAD_CPUTIME_ID)
                            t0_wall = time.perf_counter_ns()
                            html_str = _decode_bytes(payload, charset)
                            extracted = fn(payload, html_str, url)
                            t1_wall = time.perf_counter_ns()
                            t1_cpu = time.clock_gettime_ns(time.CLOCK_THREAD_CPUTIME_ID)
                            docs_served += 1
                            # Optional test-only delay OUTSIDE CPU clock to verify dual-clock separation.
                            if ipc_delay_ms > 0.0:
                                time.sleep(min(ipc_delay_ms, 500.0) / 1000.0)
                            rss_b, uss_b = _read_rss_uss_bytes()
                            out_bytes = extracted.encode("utf-8")
                            _write_frame(
                                conn,
                                {
                                    "ok": True,
                                    "request_id": req_id,
                                    "pid": pid,
                                    "docs_served": docs_served,
                                    "worker_cpu_ns": max(0, t1_cpu - t0_cpu),
                                    "worker_parse_wall_ns": max(0, t1_wall - t0_wall),
                                    "rss_bytes": rss_b,
                                    "uss_bytes": uss_b,
                                    "error": None,
                                },
                                out_bytes,
                            )
                        except Exception as exc:
                            rss_b, uss_b = _read_rss_uss_bytes()
                            _write_frame(
                                conn,
                                {
                                    "ok": False,
                                    "request_id": req_id,
                                    "pid": pid,
                                    "docs_served": docs_served,
                                    "worker_cpu_ns": 0,
                                    "worker_parse_wall_ns": 0,
                                    "rss_bytes": rss_b,
                                    "uss_bytes": uss_b,
                                    "error": f"{type(exc).__name__}: {exc}",
                                },
                                b"",
                            )
                    else:
                        _write_frame(
                            conn,
                            {"ok": False, "request_id": req_id, "error": f"unknown cmd: {cmd}"},
                            b"",
                        )
    finally:
        srv.close()
        if os.path.exists(socket_path):
            try:
                os.unlink(socket_path)
            except OSError:
                pass
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Athena-CloudBench v6 persistent Python SOTA worker"
    )
    parser.add_argument("--socket", required=True, help="Unix domain socket path")
    args = parser.parse_args()
    return serve(args.socket)


if __name__ == "__main__":
    raise SystemExit(main())
