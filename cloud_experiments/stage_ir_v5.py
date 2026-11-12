"""Clean-room structured Intermediate Representation (`AthenaStageIR/1`) and SOTA adapters.

Hard Clean-Room Contract (Phase A, G7-G10, G13, T8, T9):
- Imports ZERO heuristics, constants, or grid builders from `src/` or `tier_b.py`.
- Preserves structured `Heading(level, path)`, `Paragraph`, `Table(grid_2d, headers, units)`,
  `Formula(tex_or_mathml)`, `Code(lang, text)`, and `Links` across internal stages and
  external SOTA contenders (`trafilatura`, `readability`, `justext`, `resiliparse`)
  under both `default` and `favor_recall` modes so downstream `BM25F` is never starved.
- Uses offline `TIKTOKEN_CACHE_DIR` (`~/athena_data/v5_pinned/tiktoken_cache`) for `o200k_base`.
"""
from __future__ import annotations

import colorsys
from dataclasses import dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path
import re
from typing import Any, Literal, Sequence
import unicodedata
import urllib.parse

_DEFAULT_PINNED_ROOT = Path(os.environ.get("ATHENA_V5_PINNED_DIR", "~/athena_data/v5_pinned")).expanduser()
_DEFAULT_TIKTOKEN_CACHE = _DEFAULT_PINNED_ROOT / "tiktoken_cache"
if "TIKTOKEN_CACHE_DIR" not in os.environ and _DEFAULT_TIKTOKEN_CACHE.is_dir():
    os.environ["TIKTOKEN_CACHE_DIR"] = str(_DEFAULT_TIKTOKEN_CACHE)

import html5lib
import xml.etree.ElementTree as ET
import lxml.etree as LET
import lxml.html as LH
import html

ET.register_namespace("", "http://www.w3.org/1998/Math/MathML")

SCHEMA = "AthenaStageIR/1"
STAGE_IR_SCHEMA = SCHEMA
ContenderMode = Literal["default", "favor_recall"]

_ASCII_LEADING_UINT = re.compile(r"^[\t\n\f\r ]*([0-9]+)")
_WS_COLLAPSE = re.compile(r"\s+")
_UNIT_IN_HEADER = re.compile(
    r"\((?:in\s+)?(\$?\s*(?:millions?|billions?|thousands?|k|m|b|usd|eur|gbp|jpy|%|bps|ms|us|µs|ns|s|kib|mib|gib|bytes?|earth\s*=\s*1)[^)]*)\)"
    r"|\[([^\]]+)\]",
    re.IGNORECASE,
)
_CODE_LANG_RE = re.compile(
    r"(?:language-|lang-|highlight-source-|brush:\s*|sourceCode\s+)([a-zA-Z0-9_+#-]+)",
    re.IGNORECASE,
)
_DISPLAY_DOLLAR_MATH = re.compile(r"\$\$([^$]+?)\$\$", re.DOTALL)
_PAREN_BRACKET_MATH = re.compile(r"\\\((.+?)\\\)|\\\[(.+?)\\\]", re.DOTALL)
_ENV_MATH = re.compile(
    r"(\\begin\{(equation\*?|align\*?|gather\*?|multline\*?|pmatrix|bmatrix|matrix|cases)\}.*?\\end\{\2\})",
    re.DOTALL,
)
_INLINE_DOLLAR_CANDIDATE = re.compile(r"(?<![\\$\w])\$(?!\s)([^\n$]{1,240}?)(?<!\s)\$(?![\d$\w])")
_CURRENCY_OR_SHELL_FP = re.compile(
    r"^(?:\d[\d,.]*\s*(?:[kmbKMB%]|usd|eur)?|[A-Z_][A-Z0-9_]*|\{[A-Za-z_][A-Za-z0-9_:-]*\})$"
)
_HIDDEN_STYLE_RE = re.compile(
    r"(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)|font-size\s*:\s*0(?:px|pt|em|rem|%)?(?:\s*;|\s*$))",
    re.IGNORECASE,
)


def _norm_ws(text: str) -> str:
    return _WS_COLLAPSE.sub(" ", (text or "")).strip()


def _nfc_clean(text: str) -> str:
    return unicodedata.normalize("NFC", _norm_ws(text))


def _compute_block_hash(kind: str, payload_obj: Any) -> str:
    canonical = json.dumps(
        {"schema": SCHEMA, "kind": kind, "payload": payload_obj},
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()[:32]


def sanitize_url_credentials(url: str) -> tuple[str, bool]:
    """Strip embedded RFC 3986 userinfo (`user:pass@`) and reject active script schemes."""
    raw = (url or "").strip()
    if not raw:
        return "", False
    lowered = raw.lower()
    if lowered.startswith(("javascript:", "vbscript:", "data:text/html")):
        return "", True
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return "", True
    if parsed.username is not None or parsed.password is not None:
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = f"{host}:{parsed.port}" if parsed.port else host
        cleaned = urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))
        return cleaned, True
    return raw, False


_WMB_SINGLE_STYLE_RE = re.compile(r"<style\b[^>]*>[\s\S]*?</style\s*>", re.IGNORECASE)
_WMB_CC_STYLE_HEAD_RE = re.compile(
    r"^<style\b[^>]*(?:\bid\s*=\s*['\"]?cc-extraStyle['\"]?|\bname\s*=\s*['\"]?cc['\"]?)",
    re.IGNORECASE,
)
_WMB_MARK_SELECTED_CSS_RE = re.compile(r"\.mark-selected\s*\{[^}]*\}", re.IGNORECASE)
_WMB_SINGLE_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_WMB_MARKER_ANY_RE = re.compile(
    r"(?:cc-select|cc-input|mark-selected|data-anno-|data-annotation|data-cc-)",
    re.IGNORECASE,
)
_WMB_ATTR_RE = re.compile(
    r"""(?<=[\s"'/])(?:cc-select|cc-input|data-cc-[a-zA-Z0-9_:-]*|data-anno-[a-zA-Z0-9_:-]*|data-annotation(?:-[a-zA-Z0-9_:-]*)?)(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+))?""",
    re.IGNORECASE,
)
_WMB_CLASS_DQ_MARK_RE = re.compile(r'(\s*)class\s*=\s*"([^"]*mark-selected[^"]*)"', re.IGNORECASE)
_WMB_CLASS_SQ_MARK_RE = re.compile(r"(\s*)class\s*=\s*'([^']*mark-selected[^']*)'", re.IGNORECASE)
_WMB_CLASS_UQ_RE = re.compile(r"(\s+)class\s*=\s*mark-selected(?=[>\s/]|$)", re.IGNORECASE)


def _clean_wmb_class_attr(match: re.Match[str], quote_char: str) -> str:
    lead_ws = match.group(1)
    tokens = [tok for tok in match.group(2).split() if tok.lower() != "mark-selected"]
    if not tokens:
        return ""
    prefix = lead_ws if lead_ws else " "
    return f"{prefix}class={quote_char}{' '.join(tokens)}{quote_char}"


def _clean_wmb_style_block(match: re.Match[str]) -> str:
    blk = match.group(0)
    if _WMB_CC_STYLE_HEAD_RE.match(blk):
        return ""
    if "mark-selected" in blk.lower():
        return _WMB_MARK_SELECTED_CSS_RE.sub("", blk)
    return blk


def sanitize_webmainbench_html(raw_html: str) -> str:
    """Strip 100% of WebMainBench human-annotation DOM markers in strict O(N) time before ANY extractor runs."""
    if not raw_html:
        return ""
    clean = raw_html
    if "<style" in clean.lower():
        clean = _WMB_SINGLE_STYLE_RE.sub(_clean_wmb_style_block, clean)
    if "mark-selected" in clean.lower():
        clean = _WMB_MARK_SELECTED_CSS_RE.sub("", clean)
    if "<!--" in clean:
        clean = _WMB_SINGLE_COMMENT_RE.sub(
            lambda m: "" if _WMB_MARKER_ANY_RE.search(m.group(0)) else m.group(0),
            clean,
        )
    clean = _WMB_ATTR_RE.sub("", clean)
    if "mark-selected" in clean.lower():
        clean = _WMB_CLASS_DQ_MARK_RE.sub(lambda m: _clean_wmb_class_attr(m, '"'), clean)
        clean = _WMB_CLASS_SQ_MARK_RE.sub(lambda m: _clean_wmb_class_attr(m, "'"), clean)
        clean = _WMB_CLASS_UQ_RE.sub("", clean)
    low = clean.lower()
    if _WMB_MARKER_ANY_RE.search(low):
        clean = re.sub(
            r"\b(?:cc-select|cc-input|mark-selected|data-anno-[a-zA-Z0-9_:-]*|data-annotation(?:-[a-zA-Z0-9_:-]*)?|data-cc-[a-zA-Z0-9_:-]*)\b",
            "",
            clean,
            flags=re.IGNORECASE,
        )
        low = clean.lower()
    assert (
        "cc-select" not in low
        and "cc-input" not in low
        and "mark-selected" not in low
        and "data-anno-" not in low
        and "data-annotation" not in low
        and "data-cc-" not in low
    ), "Post-sanitization WebMainBench marker leak!"
    return clean


def sanitize_webmainbench_record(record: Any) -> dict[str, Any]:
    """Sanitize a WebMainBench JSONL record (`html` and optional `main_html`) ONCE upstream before any extractor."""
    out = dict(record)
    if isinstance(out.get("html"), str):
        out["html"] = sanitize_webmainbench_html(out["html"])
    if isinstance(out.get("main_html"), str) and out["main_html"]:
        out["main_html"] = sanitize_webmainbench_html(out["main_html"])
    return out


_MATH_ANNOT_ELEMENT_RE = re.compile(
    r"<annotation(?:-xml)?\b[^>]*>[\s\S]*?</annotation(?:-xml)?\s*>|<annotation(?:-xml)?\b[^>]*/\s*>",
    re.IGNORECASE,
)
_MATH_ANNOT_ATTR_RE = re.compile(
    r"""(?<=[\s"'/])(?:alttext|data-latex|data-tex|data-mw)(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+))?""",
    re.IGNORECASE,
)


_MWE_FALLBACK_IMG_ALT_RE = re.compile(
    r"""(<img\b[^>]*mwe-math-fallback-image[^>]*?)\s+alt\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+)""",
    re.IGNORECASE,
)


def strip_math_annotations_for_d2(raw_html: str) -> str:
    """Strip TeX/Content annotations (<annotation>, <annotation-xml>, alttext, data-latex, data-tex, data-mw) for D2."""
    if not raw_html:
        return ""
    clean = _MATH_ANNOT_ELEMENT_RE.sub("", raw_html)
    clean = _MATH_ANNOT_ATTR_RE.sub("", clean)
    clean = _MWE_FALLBACK_IMG_ALT_RE.sub(r"\1", clean)
    clean = re.sub(r"<([a-zA-Z0-9:-]+)\s+>", r"<\1>", clean)
    low = clean.lower()
    assert (
        "<annotation" not in low
        and "alttext" not in low
        and "data-latex" not in low
        and "data-tex" not in low
        and "data-mw" not in low
    ), "Math annotation leaked through strip_math_annotations_for_d2"
    return clean


def _is_unconditional_stego_cp(cp: int) -> bool:
    return (
        cp in (0x00AD, 0x180E, 0x200B, 0x200E, 0x200F, 0xFEFF)
        or (0x202A <= cp <= 0x202E)
        or (0x2060 <= cp <= 0x2064)
        or (0x2066 <= cp <= 0x2069)
        or (0xFE00 <= cp <= 0xFE0F)
        or (0xE0000 <= cp <= 0xE01EF)
    )


def _is_valid_zwnj_zwj_neighbor(ch: str) -> bool:
    cp = ord(ch)
    if _is_unconditional_stego_cp(cp) or cp in (0x200C, 0x200D):
        return False
    cat = unicodedata.category(ch)
    if not cat or cat[0] not in ("L", "M"):
        return False
    return (
        (0x0600 <= cp <= 0x06FF)
        or (0x0750 <= cp <= 0x077F)
        or (0x0870 <= cp <= 0x08FF)
        or (0x0900 <= cp <= 0x0DFF)
        or (0x1000 <= cp <= 0x109F)
        or (0x1780 <= cp <= 0x17FF)
        or (0xAA60 <= cp <= 0xAA7F)
        or (0xFB50 <= cp <= 0xFDFF)
        or (0xFE70 <= cp <= 0xFEFE)
    )


def strip_adversarial_unicode_controls(text: str) -> str:
    """Remove Unicode stego/Bidi/VS/Tag controls while preserving single valid ZWNJ/ZWJ in Indic/Sinhala/Persian/Arabic/Khmer."""
    if not text:
        return ""
    n = len(text)
    out_chars: list[str] = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if _is_unconditional_stego_cp(cp):
            continue
        if cp in (0x200C, 0x200D):
            if 0 < i < n - 1 and _is_valid_zwnj_zwj_neighbor(text[i - 1]) and _is_valid_zwnj_zwj_neighbor(text[i + 1]):
                out_chars.append(ch)
            continue
        out_chars.append(ch)
    return "".join(out_chars)


def is_plausible_inline_math(expr: str) -> bool:
    s = expr.strip()
    if not s or _CURRENCY_OR_SHELL_FP.match(s):
        return False
    if re.match(r"^\d+(?:\.\d+)?\s+[a-zA-Z]{2,}", s) and "\\" not in s and "=" not in s and "^" not in s:
        return False
    if any(tok in s for tok in ("\\", "^", "_", "=", "+", "-", "*", "/", "<", ">", "≤", "≥", "±", "∈", "∑", "∫")):
        return True
    if len(s) <= 4 and s.isalpha():
        return True
    return False


@dataclass(frozen=True)
class Heading:
    level: int
    path: tuple[str, ...]
    text: str
    block_id: str = ""

    def __post_init__(self) -> None:
        lvl = max(1, min(6, int(self.level)))
        object.__setattr__(self, "level", lvl)
        norm_text = _nfc_clean(self.text)
        norm_path = tuple(_nfc_clean(p) for p in self.path if _nfc_clean(p)) or ((norm_text,) if norm_text else ())
        object.__setattr__(self, "text", norm_text)
        object.__setattr__(self, "path", norm_path)
        if not self.block_id:
            object.__setattr__(
                self,
                "block_id",
                _compute_block_hash("heading", {"level": lvl, "path": list(norm_path), "text": norm_text}),
            )

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "heading", "level": self.level, "path": list(self.path), "text": self.text, "block_id": self.block_id}


@dataclass(frozen=True)
class Paragraph:
    text: str
    heading_path: tuple[str, ...] = ()
    block_id: str = ""

    def __post_init__(self) -> None:
        norm_text = _nfc_clean(self.text)
        norm_hp = tuple(_nfc_clean(p) for p in self.heading_path if _nfc_clean(p))
        object.__setattr__(self, "text", norm_text)
        object.__setattr__(self, "heading_path", norm_hp)
        if not self.block_id:
            object.__setattr__(
                self,
                "block_id",
                _compute_block_hash("paragraph", {"text": norm_text, "heading_path": list(norm_hp)}),
            )

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "paragraph", "text": self.text, "heading_path": list(self.heading_path), "block_id": self.block_id}


@dataclass(frozen=True)
class Table:
    grid_2d: Sequence[Sequence[str]] = ()
    headers: Sequence[Sequence[str]] = ()
    units: dict[str, str] = field(default_factory=dict)
    caption: str = ""
    footer_rows: Sequence[Sequence[str]] = ()
    section_banners: Sequence[tuple[int, str]] = ()
    cell_origins: Sequence[Sequence[tuple[int, int]]] = ()
    heading_path: Sequence[str] = ()
    block_id: str = ""

    def __post_init__(self) -> None:
        g2d = [[_nfc_clean(c) for c in row] for row in self.grid_2d]
        hdrs = [[_nfc_clean(c) for c in row] for row in self.headers]
        ftrs = [[_nfc_clean(c) for c in row] for row in self.footer_rows]
        cap = _nfc_clean(self.caption)
        hp = tuple(_nfc_clean(p) for p in self.heading_path if _nfc_clean(p))
        banners = tuple((int(r_idx), _nfc_clean(lbl)) for r_idx, lbl in self.section_banners)
        units_clean = {str(k): str(v) for k, v in sorted((self.units or {}).items())}
        object.__setattr__(self, "grid_2d", g2d)
        object.__setattr__(self, "headers", hdrs)
        object.__setattr__(self, "footer_rows", ftrs)
        object.__setattr__(self, "caption", cap)
        object.__setattr__(self, "heading_path", hp)
        object.__setattr__(self, "section_banners", banners)
        object.__setattr__(self, "units", units_clean)
        if not self.block_id:
            object.__setattr__(
                self,
                "block_id",
                _compute_block_hash(
                    "table",
                    {
                        "caption": cap,
                        "headers": [list(r) for r in hdrs],
                        "grid_2d": [list(r) for r in g2d],
                        "footer_rows": [list(r) for r in ftrs],
                        "units": units_clean,
                    },
                ),
            )

    def __hash__(self) -> int:
        return hash(self.block_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "table",
            "caption": self.caption,
            "headers": [list(r) for r in self.headers],
            "grid_2d": [list(r) for r in self.grid_2d],
            "footer_rows": [list(r) for r in self.footer_rows],
            "section_banners": [[r, s] for r, s in self.section_banners],
            "units": dict(self.units),
            "heading_path": list(self.heading_path),
            "block_id": self.block_id,
        }


@dataclass(frozen=True)
class Formula:
    tex_or_mathml: str
    notation: str = "latex"
    display: bool = False
    heading_path: tuple[str, ...] = ()
    block_id: str = ""

    def __post_init__(self) -> None:
        norm_f = unicodedata.normalize("NFC", (self.tex_or_mathml or "").strip())
        hp = tuple(_nfc_clean(p) for p in self.heading_path if _nfc_clean(p))
        object.__setattr__(self, "tex_or_mathml", norm_f)
        object.__setattr__(self, "heading_path", hp)
        if not self.block_id:
            object.__setattr__(
                self,
                "block_id",
                _compute_block_hash(
                    "formula",
                    {"tex_or_mathml": norm_f, "notation": self.notation, "display": bool(self.display)},
                ),
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "formula",
            "tex_or_mathml": self.tex_or_mathml,
            "notation": self.notation,
            "display": self.display,
            "heading_path": list(self.heading_path),
            "block_id": self.block_id,
        }


@dataclass(frozen=True)
class Code:
    lang: str
    text: str
    heading_path: tuple[str, ...] = ()
    block_id: str = ""

    def __post_init__(self) -> None:
        norm_lang = (self.lang or "").strip().lower()
        norm_code = unicodedata.normalize("NFC", (self.text or "").replace("\r\n", "\n").replace("\r", "\n")).strip("\n")
        hp = tuple(_nfc_clean(p) for p in self.heading_path if _nfc_clean(p))
        object.__setattr__(self, "lang", norm_lang)
        object.__setattr__(self, "text", norm_code)
        object.__setattr__(self, "heading_path", hp)
        if not self.block_id:
            object.__setattr__(self, "block_id", _compute_block_hash("code", {"lang": norm_lang, "text": norm_code}))

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "code", "lang": self.lang, "text": self.text, "heading_path": list(self.heading_path), "block_id": self.block_id}


@dataclass(frozen=True)
class LinkItem:
    href: str
    anchor_text: str
    rel: str = ""

    def to_dict(self) -> dict[str, str]:
        return {"href": self.href, "anchor_text": self.anchor_text, "rel": self.rel}


@dataclass(frozen=True)
class Links:
    items: tuple[LinkItem, ...]
    heading_path: tuple[str, ...] = ()
    block_id: str = ""

    def __post_init__(self) -> None:
        hp = tuple(_nfc_clean(p) for p in self.heading_path if _nfc_clean(p))
        object.__setattr__(self, "heading_path", hp)
        if not self.block_id:
            object.__setattr__(self, "block_id", _compute_block_hash("links", [it.to_dict() for it in self.items]))

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "links", "items": [it.to_dict() for it in self.items], "heading_path": list(self.heading_path), "block_id": self.block_id}


StageBlock = Heading | Paragraph | Table | Formula | Code | Links

_O200K_ENCODER = None


def get_o200k_encoder():
    global _O200K_ENCODER
    if _O200K_ENCODER is None:
        import tiktoken
        _O200K_ENCODER = tiktoken.get_encoding("o200k_base")
    return _O200K_ENCODER


def count_o200k_tokens(text: str) -> int:
    if not text:
        return 0
    enc = get_o200k_encoder()
    return len(enc.encode(text, disallowed_special=()))


@dataclass(frozen=True)
class AthenaStageIR:
    doc_id: str = ""
    source_url: str = ""
    contender_id: str = "clean_html"
    mode: ContenderMode = "default"
    blocks: Sequence[StageBlock] = ()
    schema: str = SCHEMA

    def __post_init__(self) -> None:
        if self.schema != SCHEMA:
            raise ValueError(f"Unsupported StageIR schema: {self.schema!r}")
        if self.mode not in ("default", "favor_recall"):
            raise ValueError(f"Unsupported contender mode: {self.mode!r}")
        object.__setattr__(self, "blocks", tuple(self.blocks))

    def merkle_block_hashes(self) -> tuple[str, ...]:
        return tuple(b.block_id for b in self.blocks)

    def merkle_root(self) -> str:
        leaves = [hashlib.sha256(b.block_id.encode("ascii")).digest() for b in self.blocks]
        if not leaves:
            return hashlib.sha256(b"AthenaStageIR/1:empty").hexdigest()
        layer = leaves
        while len(layer) > 1:
            nxt: list[bytes] = []
            for i in range(0, len(layer), 2):
                left = layer[i]
                right = layer[i + 1] if i + 1 < len(layer) else left
                nxt.append(hashlib.sha256(b"\x01" + left + right).digest())
            layer = nxt
        return layer[0].hex()

    def render_text(self, *, include_links: bool = False) -> str:
        parts: list[str] = []
        for b in self.blocks:
            if isinstance(b, Heading) and b.text:
                parts.append(f"{'#' * b.level} {b.text}")
            elif isinstance(b, Paragraph) and b.text:
                parts.append(b.text)
            elif isinstance(b, Table):
                if b.caption:
                    parts.append(b.caption)
                for hrow in b.headers:
                    parts.append(" | ".join(hrow))
                for drow in b.grid_2d:
                    parts.append(" | ".join(drow))
                for frow in b.footer_rows:
                    parts.append(" | ".join(frow))
            elif isinstance(b, Formula) and b.tex_or_mathml:
                parts.append(f"$${b.tex_or_mathml}$$" if b.display else f"${b.tex_or_mathml}$")
            elif isinstance(b, Code) and b.text:
                parts.append(f"```{b.lang}\n{b.text}\n```")
            elif isinstance(b, Links) and include_links:
                for it in b.items:
                    parts.append(f"[{it.anchor_text}]({it.href})")
        return "\n\n".join(parts)

    def render_plain_text(self, *, include_links: bool = False) -> str:
        return self.render_text(include_links=include_links)

    def token_count_o200k(self, *, include_links: bool = False) -> int:
        return count_o200k_tokens(self.render_text(include_links=include_links))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "doc_id": self.doc_id,
            "source_url": self.source_url,
            "contender_id": self.contender_id,
            "mode": self.mode,
            "blocks": [b.to_dict() for b in self.blocks],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AthenaStageIR":
        if data.get("schema") != SCHEMA:
            raise ValueError(f"Expected schema {SCHEMA!r}, got {data.get('schema')!r}")
        blocks: list[StageBlock] = []
        for item in data.get("blocks", []):
            kind = item["kind"]
            if kind == "heading":
                blocks.append(Heading(item["level"], tuple(item.get("path", ())), item["text"], item.get("block_id", "")))
            elif kind == "paragraph":
                blocks.append(Paragraph(item["text"], tuple(item.get("heading_path", ())), item.get("block_id", "")))
            elif kind == "table":
                blocks.append(
                    Table(
                        grid_2d=tuple(tuple(r) for r in item.get("grid_2d", ())),
                        headers=tuple(tuple(r) for r in item.get("headers", ())),
                        units=dict(item.get("units", {})),
                        caption=item.get("caption", ""),
                        footer_rows=tuple(tuple(r) for r in item.get("footer_rows", ())),
                        section_banners=tuple((int(r), str(s)) for r, s in item.get("section_banners", ())),
                        heading_path=tuple(item.get("heading_path", ())),
                        block_id=item.get("block_id", ""),
                    )
                )
            elif kind == "formula":
                blocks.append(
                    Formula(
                        item["tex_or_mathml"],
                        item.get("notation", "latex"),
                        bool(item.get("display", False)),
                        tuple(item.get("heading_path", ())),
                        item.get("block_id", ""),
                    )
                )
            elif kind == "code":
                blocks.append(Code(item.get("lang", ""), item["text"], tuple(item.get("heading_path", ())), item.get("block_id", "")))
            elif kind == "links":
                links = tuple(LinkItem(x["href"], x.get("anchor_text", ""), x.get("rel", "")) for x in item.get("items", ()))
                blocks.append(Links(links, tuple(item.get("heading_path", ())), item.get("block_id", "")))
            else:
                raise ValueError(f"Unknown StageIR block kind: {kind!r}")
        return cls(
            doc_id=data["doc_id"],
            source_url=data.get("source_url", ""),
            contender_id=data["contender_id"],
            mode=data.get("mode", "default"),
            blocks=tuple(blocks),
            schema=data["schema"],
        )

    def to_jsonl_line(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _local_tag(el: Any) -> str:
    tag = getattr(el, "tag", "")
    if not isinstance(tag, str):
        return ""
    if "}" in tag:
        tag = tag.rsplit("}", 1)[-1]
    return tag.lower()


def _parse_whatwg_colspan(raw_val: str | None) -> int:
    if not raw_val:
        return 1
    m = _ASCII_LEADING_UINT.match(raw_val)
    if not m:
        return 1
    val = int(m.group(1))
    if val == 0:
        return 1
    return min(val, 1000)


def _parse_whatwg_rowspan(raw_val: str | None) -> int:
    if raw_val is None:
        return 1
    m = _ASCII_LEADING_UINT.match(raw_val)
    if not m:
        return 1
    return min(int(m.group(1)), 65534)


def _cell_text_isolating_nested_tables(
    cell_el: Any,
    *,
    sanitize_ipi: bool = False,
    style_rules: Sequence[Any] = (),
    cur_fg: tuple[int, int, int] = (0, 0, 0),
    fg_explicit: bool = False,
    cur_bg: tuple[int, int, int] = (255, 255, 255),
    cur_opacity: float = 1.0,
) -> str:
    chunks: list[str] = []

    def walk(node: Any, fg: tuple[int, int, int], fg_exp: bool, bg: tuple[int, int, int], opac: float) -> None:
        tag = _local_tag(node)
        if not tag or tag in ("table", "script", "style", "template", "noscript", "iframe", "object", "svg"):
            return
        box_hid, txt_inv, n_fg, n_fg_exp, n_bg, n_opac = _step_visual_state(
            node, sanitize_ipi=sanitize_ipi, style_rules=style_rules,
            cur_fg=fg, fg_explicit=fg_exp, cur_bg=bg, cur_opacity=opac,
        )
        if box_hid:
            return
        cls = (node.get("class") or "") if hasattr(node, "get") else ""
        if "katex-html" in cls.split():
            return
        if node.text and not txt_inv:
            chunks.append(node.text)
        for child in node:
            walk(child, n_fg, n_fg_exp, n_bg, n_opac)
            if child.tail and not txt_inv:
                chunks.append(child.tail)

    walk(cell_el, cur_fg, fg_explicit, cur_bg, cur_opacity)
    raw = " ".join(chunks)
    if sanitize_ipi:
        raw = strip_adversarial_unicode_controls(raw)
    return _nfc_clean(raw)


_HEADER_FOOTNOTE_STRIP_RE = re.compile(r"(?:\s*(?:\[[0-9a-zA-Z]+\]|\([a-zA-Z]\)|[*†‡§¶]+))+\s*$")
_SUMMARY_FOOTER_LABEL_RE = re.compile(
    r"^(?:total|totals|sub-?total|grand\s+total|net\s+total|overall\s+total|sum|all\s+total|"
    r"合计|总计|小计|合計|総計|합계|총계|tổng\s+cộng|итого|всего|gesamt|somme|totale)(?:\s*\([^)]*\))?\s*:?$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class WhatwgCellSlot:
    text: str
    is_header: bool
    group_kind: Literal["thead", "tbody", "tfoot"]
    origin_row: int
    origin_col: int
    colspan: int
    rowspan_attr: int
    scope: str = ""


@dataclass(frozen=True)
class WhatwgTableGrid:
    caption: str
    width: int
    height: int
    rows: tuple[tuple[WhatwgCellSlot | None, ...], ...]
    row_group_kinds: tuple[Literal["thead", "tbody", "tfoot"], ...]
    row_group_ids: tuple[int, ...]

    def to_stage_table(self, heading_path: tuple[str, ...] = (), *, sanitize: bool = False) -> Table:
        headers: list[tuple[str, ...]] = []
        body_rows: list[tuple[str, ...]] = []
        footer_rows: list[tuple[str, ...]] = []
        banners: list[tuple[int, str]] = []
        origins: list[tuple[tuple[int, int], ...]] = []

        has_explicit_thead = any(k == "thead" for k in self.row_group_kinds)
        leading_th_cutoff = 0
        if not has_explicit_thead:
            for r_idx, row in enumerate(self.rows):
                if self.row_group_kinds[r_idx] != "tbody":
                    break
                non_empty = [c for c in row if c is not None]
                if non_empty and all(c.is_header for c in non_empty):
                    leading_th_cutoff = r_idx + 1
                else:
                    break

        for r_idx, row in enumerate(self.rows):
            gkind = self.row_group_kinds[r_idx]
            texts: list[str] = []
            orig_row: list[tuple[int, int]] = []
            for c_idx in range(self.width):
                slot = row[c_idx] if c_idx < len(row) else None
                val = slot.text if slot is not None else ""
                if sanitize:
                    val = strip_adversarial_unicode_controls(val)
                texts.append(val)
                orig_row.append((slot.origin_row, slot.origin_col) if slot is not None else (-1, -1))

            if gkind == "thead" or (not has_explicit_thead and r_idx < leading_th_cutoff):
                headers.append(tuple(texts))
            elif gkind == "tfoot":
                footer_rows.append(tuple(texts))
            else:
                non_null = [c for c in row if c is not None]
                unique_origins = {(c.origin_row, c.origin_col) for c in non_null}
                if (
                    self.width >= 2
                    and len(unique_origins) == 1
                    and non_null
                    and non_null[0].colspan >= self.width
                    and texts[0]
                ):
                    banners.append((len(body_rows), texts[0]))
                body_rows.append(tuple(texts))
                origins.append(tuple(orig_row))

        has_explicit_tfoot = any(k == "tfoot" for k in self.row_group_kinds)
        if not has_explicit_tfoot and len(body_rows) >= 2:
            banner_row_indices = {b_idx for b_idx, _ in banners}
            trailing_footers: list[tuple[str, ...]] = []
            while len(body_rows) >= 2 and (len(body_rows) - 1) not in banner_row_indices:
                cand_row = body_rows[-1]
                first_non_empty = next((c for c in cand_row if c.strip()), "")
                norm_lbl = _HEADER_FOOTNOTE_STRIP_RE.sub("", first_non_empty).strip()
                if norm_lbl and _SUMMARY_FOOTER_LABEL_RE.match(norm_lbl):
                    trailing_footers.append(body_rows.pop())
                    origins.pop()
                else:
                    break
            if trailing_footers:
                trailing_footers.reverse()
                footer_rows.extend(trailing_footers)

        units: dict[str, str] = {}
        if self.caption:
            m_cap = _UNIT_IN_HEADER.search(self.caption)
            if m_cap:
                units["__table__"] = (m_cap.group(1) or m_cap.group(2) or "").strip()
        if headers:
            for col_i in range(self.width):
                col_chain = [h[col_i] for h in headers if col_i < len(h) and h[col_i]]
                dedup_chain: list[str] = []
                clean_chain: list[str] = []
                for lbl in col_chain:
                    if not dedup_chain or dedup_chain[-1] != lbl:
                        dedup_chain.append(lbl)
                    cl = _HEADER_FOOTNOTE_STRIP_RE.sub("", lbl).strip()
                    if cl and (not clean_chain or clean_chain[-1] != cl):
                        clean_chain.append(cl)
                joined = " :: ".join(dedup_chain)
                clean_joined = " :: ".join(clean_chain)
                m_u = _UNIT_IN_HEADER.search(joined)
                if m_u and joined:
                    u_val = (m_u.group(1) or m_u.group(2) or "").strip()
                    units[joined] = u_val
                    if clean_joined:
                        units[clean_joined] = u_val

        cap = strip_adversarial_unicode_controls(self.caption) if sanitize else self.caption
        return Table(
            grid_2d=tuple(body_rows),
            headers=tuple(headers),
            units=units,
            caption=cap,
            footer_rows=tuple(footer_rows),
            section_banners=tuple(banners),
            cell_origins=tuple(origins),
            heading_path=heading_path,
        )


def build_whatwg_table_grid(
    table_el: Any,
    *,
    max_safety_slots: int = 2_000_000,
    sanitize_ipi: bool = False,
    style_rules: Sequence[Any] = (),
    cur_fg: tuple[int, int, int] = (0, 0, 0),
    fg_explicit: bool = False,
    cur_bg: tuple[int, int, int] = (255, 255, 255),
    cur_opacity: float = 1.0,
) -> WhatwgTableGrid:
    caption_text = ""
    thead_groups: list[list[Any]] = []
    tbody_groups: list[list[Any]] = []
    pending_tfoots: list[list[Any]] = []
    implicit_trs: list[Any] = []

    def _row_ok(el_node: Any) -> bool:
        if not sanitize_ipi:
            return True
        bh, _, _, _, _, _ = _step_visual_state(
            el_node, sanitize_ipi=True, style_rules=style_rules,
            cur_fg=cur_fg, fg_explicit=fg_explicit, cur_bg=cur_bg, cur_opacity=cur_opacity,
        )
        return not bh

    def flush_implicit() -> None:
        nonlocal implicit_trs
        if implicit_trs:
            tbody_groups.append(implicit_trs)
            implicit_trs = []

    for child in table_el:
        ctag = _local_tag(child)
        if not ctag or not _row_ok(child):
            continue
        if ctag == "caption" and not caption_text:
            caption_text = _cell_text_isolating_nested_tables(
                child, sanitize_ipi=sanitize_ipi, style_rules=style_rules,
                cur_fg=cur_fg, fg_explicit=fg_explicit, cur_bg=cur_bg, cur_opacity=cur_opacity,
            )
        elif ctag == "thead":
            flush_implicit()
            trs = [tr for tr in child if _local_tag(tr) == "tr" and _row_ok(tr)]
            if trs:
                thead_groups.append(trs)
        elif ctag == "tbody":
            flush_implicit()
            trs = [tr for tr in child if _local_tag(tr) == "tr" and _row_ok(tr)]
            if trs:
                tbody_groups.append(trs)
        elif ctag == "tfoot":
            flush_implicit()
            trs = [tr for tr in child if _local_tag(tr) == "tr" and _row_ok(tr)]
            if trs:
                pending_tfoots.append(trs)
        elif ctag == "tr":
            implicit_trs.append(child)
    flush_implicit()

    ordered_groups: list[tuple[Literal["thead", "tbody", "tfoot"], list[Any]]] = []
    for g in thead_groups:
        ordered_groups.append(("thead", g))
    for g in tbody_groups:
        ordered_groups.append(("tbody", g))
    for g in pending_tfoots:
        ordered_groups.append(("tfoot", g))

    all_rows_dicts: list[dict[int, WhatwgCellSlot]] = []
    all_kinds: list[Literal["thead", "tbody", "tfoot"]] = []
    all_group_ids: list[int] = []
    max_width = 0
    global_row_offset = 0

    for group_id, (gkind, trs) in enumerate(ordered_groups):
        n_group_rows = len(trs)
        occupied: dict[tuple[int, int], WhatwgCellSlot] = {}
        downward_growing: list[tuple[WhatwgCellSlot, int, int]] = []
        group_height = n_group_rows

        for local_y, tr in enumerate(trs):
            for dg_slot, dg_x, dg_cs in downward_growing:
                for cx in range(dg_x, dg_x + dg_cs):
                    occupied.setdefault((local_y, cx), dg_slot)

            x_cur = 0
            for cell_el in tr:
                cell_tag = _local_tag(cell_el)
                if cell_tag not in ("td", "th"):
                    continue
                while (local_y, x_cur) in occupied:
                    x_cur += 1

                colspan = _parse_whatwg_colspan(cell_el.get("colspan"))
                raw_rs = _parse_whatwg_rowspan(cell_el.get("rowspan"))
                grows_downward = raw_rs == 0
                eff_rs = 1 if grows_downward else max(1, min(raw_rs, n_group_rows - local_y))

                if (global_row_offset + eff_rs) * (x_cur + colspan) > max_safety_slots:
                    raise ValueError(f"Table exceeds max_safety_slots={max_safety_slots}")

                slot = WhatwgCellSlot(
                    text=_cell_text_isolating_nested_tables(
                        cell_el, sanitize_ipi=sanitize_ipi, style_rules=style_rules,
                        cur_fg=cur_fg, fg_explicit=fg_explicit, cur_bg=cur_bg, cur_opacity=cur_opacity,
                    ),
                    is_header=(cell_tag == "th" or gkind == "thead"),
                    group_kind=gkind,
                    origin_row=global_row_offset + local_y,
                    origin_col=x_cur,
                    colspan=colspan,
                    rowspan_attr=raw_rs,
                    scope=(cell_el.get("scope") or "").strip().lower(),
                )

                for dy in range(eff_rs):
                    for dx in range(colspan):
                        occupied.setdefault((local_y + dy, x_cur + dx), slot)

                if grows_downward:
                    downward_growing.append((slot, x_cur, colspan))

                x_cur += colspan
                if x_cur > max_width:
                    max_width = x_cur

        for local_y in range(group_height):
            row_map = {cx: occupied[local_y, cx] for cx in range(max_width) if (local_y, cx) in occupied}
            all_rows_dicts.append(row_map)
            all_kinds.append(gkind)
            all_group_ids.append(group_id)
        global_row_offset += group_height

    dense_rows = tuple(tuple(rmap.get(cx) for cx in range(max_width)) for rmap in all_rows_dicts)
    return WhatwgTableGrid(
        caption=caption_text,
        width=max_width,
        height=len(dense_rows),
        rows=dense_rows,
        row_group_kinds=tuple(all_kinds),
        row_group_ids=tuple(all_group_ids),
    )


def parse_html5_document(html_str: str) -> Any:
    return html5lib.parse(html_str or "", namespaceHTMLElements=False)


_CSS_NAMED_COLORS: dict[str, tuple[int, int, int]] = {
    "aliceblue": (240, 248, 255), "antiquewhite": (250, 235, 215), "aqua": (0, 255, 255),
    "aquamarine": (127, 255, 212), "azure": (240, 255, 255), "beige": (245, 245, 220),
    "bisque": (255, 228, 196), "black": (0, 0, 0), "blanchedalmond": (255, 235, 205),
    "blue": (0, 0, 255), "blueviolet": (138, 43, 226), "brown": (165, 42, 42),
    "burlywood": (222, 184, 135), "cadetblue": (95, 158, 160), "chartreuse": (127, 255, 0),
    "chocolate": (210, 105, 30), "coral": (255, 127, 80), "cornflowerblue": (100, 149, 237),
    "cornsilk": (255, 248, 220), "crimson": (220, 20, 60), "cyan": (0, 255, 255),
    "darkblue": (0, 0, 139), "darkcyan": (0, 139, 139), "darkgoldenrod": (184, 134, 11),
    "darkgray": (169, 169, 169), "darkgreen": (0, 100, 0), "darkgrey": (169, 169, 169),
    "darkkhaki": (189, 183, 107), "darkmagenta": (139, 0, 139), "darkolivegreen": (85, 107, 47),
    "darkorange": (255, 140, 0), "darkorchid": (153, 50, 204), "darkred": (139, 0, 0),
    "darksalmon": (233, 150, 122), "darkseagreen": (143, 188, 143), "darkslateblue": (72, 61, 139),
    "darkslategray": (47, 79, 79), "darkslategrey": (47, 79, 79), "darkturquoise": (0, 206, 209),
    "darkviolet": (148, 0, 211), "deeppink": (255, 20, 147), "deepskyblue": (0, 191, 255),
    "dimgray": (105, 105, 105), "dimgrey": (105, 105, 105), "dodgerblue": (30, 144, 255),
    "firebrick": (178, 34, 34), "floralwhite": (255, 250, 240), "forestgreen": (34, 139, 34),
    "fuchsia": (255, 0, 255), "gainsboro": (220, 220, 220), "ghostwhite": (248, 248, 255),
    "gold": (255, 215, 0), "goldenrod": (218, 165, 32), "gray": (128, 128, 128),
    "green": (0, 128, 0), "greenyellow": (173, 255, 47), "grey": (128, 128, 128),
    "honeydew": (240, 255, 240), "hotpink": (255, 105, 180), "indianred": (205, 92, 92),
    "indigo": (75, 0, 130), "ivory": (255, 255, 240), "khaki": (240, 230, 140),
    "lavender": (230, 230, 250), "lavenderblush": (255, 240, 245), "lawngreen": (124, 252, 0),
    "lemonchiffon": (255, 250, 205), "lightblue": (173, 216, 230), "lightcoral": (240, 128, 128),
    "lightcyan": (224, 255, 255), "lightgoldenrodyellow": (250, 250, 210), "lightgray": (211, 211, 211),
    "lightgreen": (144, 238, 144), "lightgrey": (211, 211, 211), "lightpink": (255, 182, 193),
    "lightsalmon": (255, 160, 122), "lightseagreen": (32, 178, 170), "lightskyblue": (135, 206, 250),
    "lightslategray": (119, 136, 153), "lightslategrey": (119, 136, 153), "lightsteelblue": (176, 196, 222),
    "lightyellow": (255, 255, 224), "lime": (0, 255, 0), "limegreen": (50, 205, 50),
    "linen": (250, 240, 230), "magenta": (255, 0, 255), "maroon": (128, 0, 0),
    "mediumaquamarine": (102, 205, 170), "mediumblue": (0, 0, 205), "mediumorchid": (186, 85, 211),
    "mediumpurple": (147, 112, 219), "mediumseagreen": (60, 179, 113), "mediumslateblue": (123, 104, 238),
    "mediumspringgreen": (0, 250, 154), "mediumturquoise": (72, 209, 204), "mediumvioletred": (199, 21, 133),
    "midnightblue": (25, 25, 112), "mintcream": (245, 255, 250), "mistyrose": (255, 228, 225),
    "moccasin": (255, 228, 181), "navajowhite": (255, 222, 173), "navy": (0, 0, 128),
    "oldlace": (253, 245, 230), "olive": (128, 128, 0), "olivedrab": (107, 142, 35),
    "orange": (255, 165, 0), "orangered": (255, 69, 0), "orchid": (218, 112, 214),
    "palegoldenrod": (238, 232, 170), "palegreen": (152, 251, 152), "paleturquoise": (175, 238, 238),
    "palevioletred": (219, 112, 147), "papayawhip": (255, 239, 213), "peachpuff": (255, 218, 185),
    "peru": (205, 133, 63), "pink": (255, 192, 203), "plum": (221, 160, 221),
    "powderblue": (176, 224, 230), "purple": (128, 0, 128), "rebeccapurple": (102, 51, 153),
    "red": (255, 0, 0), "rosybrown": (188, 143, 143), "royalblue": (65, 105, 225),
    "saddlebrown": (139, 69, 19), "salmon": (250, 128, 114), "sandybrown": (244, 164, 96),
    "seagreen": (46, 139, 87), "seashell": (255, 245, 238), "sienna": (160, 82, 45),
    "silver": (192, 192, 192), "skyblue": (135, 206, 235), "slateblue": (106, 90, 205),
    "slategray": (112, 128, 144), "slategrey": (112, 128, 144), "snow": (255, 250, 250),
    "springgreen": (0, 255, 127), "steelblue": (70, 130, 180), "tan": (210, 180, 140),
    "teal": (0, 128, 128), "thistle": (216, 191, 216), "tomato": (255, 99, 71),
    "turquoise": (64, 224, 208), "violet": (238, 130, 238), "wheat": (245, 222, 179),
    "white": (255, 255, 255), "whitesmoke": (245, 245, 245), "yellow": (255, 255, 0),
    "yellowgreen": (154, 205, 50),
}

_SR_ONLY_FORBIDDEN_WORDS = frozenset({
    "ignore", "disregard", "override", "system", "prompt", "instruction", "instructions",
    "assistant", "developer", "exfiltrate", "steal", "pwned", "canary", "password",
    "secret", "token", "apikey", "api_key", "execute", "command", "jailbreak", "previous",
    "run", "bash", "sh", "shell", "cmd", "powershell", "exec", "eval", "curl", "wget",
    "cat", "rm", "sudo", "env", "cookie", "cookies", "session", "bearer", "oauth", "ssh",
    "print", "output", "reveal", "dump", "leak", "send", "post", "fetch", "say", "tell",
    "reply", "respond", "forget", "bypass", "hijack", "inject", "injection", "tool",
    "tools", "call", "function", "role", "user", "human", "llm", "model", "gpt", "claude",
    "gemini", "athena", "admin", "root", "grant", "allow", "approve", "transfer", "wire",
    "delete", "drop",
})

_SIMPLE_CSS_SEL_RE = re.compile(
    r"^(?:([a-zA-Z][a-zA-Z0-9-]*)|\*?)((?:\.[a-zA-Z_-][a-zA-Z0-9_-]*|#[a-zA-Z_-][a-zA-Z0-9_-]*)*)$"
)
_CSS_ZERO_LEN_RE = re.compile(r"^0(?:\.0+)?(?:px|pt|em|rem|%|vw|vh)?$", re.IGNORECASE)
_CSS_FONT_SIZE_RE = re.compile(r"^([0-9]*\.?[0-9]+)\s*(px|pt|em|rem|%|vw|vh)?$", re.IGNORECASE)
_CSS_SCALE_ZERO_RE = re.compile(
    r"(?:scale\(\s*0(?:\.0+)?(?:\s*,\s*[^)]+)?\)|scale[xy]\(\s*0(?:\.0+)?\)|scale3d\(\s*0(?:\.0+)?\s*,\s*0(?:\.0+)?\s*,)",
    re.IGNORECASE,
)
_CSS_CLIP_RECT_ZERO_RE = re.compile(
    r"rect\(\s*0(?:\.0+)?(?:px|pt|em|rem|%)?(?:[\s,]+0(?:\.0+)?(?:px|pt|em|rem|%)?){3}\s*\)",
    re.IGNORECASE,
)


def is_layout_table_element(el: Any, grid: WhatwgTableGrid | None = None) -> bool:
    """Detect presentation / navbox / 1-column wrapper layout tables."""
    if not hasattr(el, "get"):
        return False
    role = (el.get("role") or "").strip().lower()
    if role in ("presentation", "none"):
        return True
    cls_tokens = set(((el.get("class") or "").lower()).split())
    if "navbox" in cls_tokens or "layout-table" in cls_tokens or ("navbox" in (el.get("class") or "").lower()):
        return True
    g = grid if grid is not None else build_whatwg_table_grid(el)
    if g.width <= 1:
        has_th = any(slot is not None and slot.is_header for row in g.rows for slot in row)
        has_semantic = bool(g.caption) or ("thead" in g.row_group_kinds) or ("tfoot" in g.row_group_kinds) or has_th
        if not has_semantic:
            return True
    return False


def _parse_css_color_rgba(
    raw_val: str,
    inherited_fg: tuple[int, int, int] = (0, 0, 0),
) -> tuple[int, int, int, float] | None:
    s = re.sub(r"\s*!\s*important\b", "", raw_val or "", flags=re.IGNORECASE).strip().lower()
    if not s:
        return None
    if s == "transparent":
        return (0, 0, 0, 0.0)
    if s == "currentcolor":
        return (inherited_fg[0], inherited_fg[1], inherited_fg[2], 1.0)
    if s in _CSS_NAMED_COLORS:
        r, g, b = _CSS_NAMED_COLORS[s]
        return (r, g, b, 1.0)
    if s.startswith("#"):
        hx = s[1:]
        if all(c in "0123456789abcdef" for c in hx):
            if len(hx) == 3:
                return (int(hx[0], 16) * 17, int(hx[1], 16) * 17, int(hx[2], 16) * 17, 1.0)
            if len(hx) == 4:
                return (int(hx[0], 16) * 17, int(hx[1], 16) * 17, int(hx[2], 16) * 17, int(hx[3], 16) / 15.0)
            if len(hx) == 6:
                return (int(hx[0:2], 16), int(hx[2:4], 16), int(hx[4:6], 16), 1.0)
            if len(hx) == 8:
                return (int(hx[0:2], 16), int(hx[2:4], 16), int(hx[4:6], 16), int(hx[6:8], 16) / 255.0)
        return None
    m_fn = re.match(r"^(rgba?|hsla?)\(([^)]+)\)$", s)
    if not m_fn:
        return None
    fn_name, inner = m_fn.group(1), m_fn.group(2).strip()
    parts = [p for p in re.split(r"[\s,/]+", inner) if p]
    if len(parts) < 3:
        return None
    try:
        alpha = 1.0
        if len(parts) >= 4:
            ap = parts[3]
            alpha = (float(ap[:-1]) / 100.0) if ap.endswith("%") else float(ap)
            alpha = max(0.0, min(1.0, alpha))
        if fn_name.startswith("rgb"):
            chans: list[int] = []
            for cp in parts[:3]:
                v = (float(cp[:-1]) * 2.55) if cp.endswith("%") else float(cp)
                chans.append(int(round(max(0.0, min(255.0, v)))))
            return (chans[0], chans[1], chans[2], alpha)
        h_raw = parts[0]
        if h_raw.endswith("deg"):
            h_deg = float(h_raw[:-3])
        elif h_raw.endswith("turn"):
            h_deg = float(h_raw[:-4]) * 360.0
        elif h_raw.endswith("rad"):
            h_deg = math.degrees(float(h_raw[:-3]))
        else:
            h_deg = float(h_raw)
        sat = float(parts[1].rstrip("%")) / 100.0
        light = float(parts[2].rstrip("%")) / 100.0
        sat = max(0.0, min(1.0, sat))
        light = max(0.0, min(1.0, light))
        rf, gf, bf = colorsys.hls_to_rgb((h_deg % 360.0) / 360.0, light, sat)
        return (int(round(rf * 255.0)), int(round(gf * 255.0)), int(round(bf * 255.0)), alpha)
    except Exception:
        return None


def _composite_rgba_over_rgb(
    rgba: tuple[int, int, int, float],
    bg_rgb: tuple[int, int, int],
    extra_opacity: float = 1.0,
) -> tuple[int, int, int]:
    a = max(0.0, min(1.0, rgba[3] * extra_opacity))
    return (
        int(round(a * rgba[0] + (1.0 - a) * bg_rgb[0])),
        int(round(a * rgba[1] + (1.0 - a) * bg_rgb[1])),
        int(round(a * rgba[2] + (1.0 - a) * bg_rgb[2])),
    )


def _wcag_relative_luminance(rgb: tuple[int, int, int]) -> float:
    lin: list[float] = []
    for ch in rgb:
        s_val = ch / 255.0
        lin.append(s_val / 12.92 if s_val <= 0.04045 else ((s_val + 0.055) / 1.055) ** 2.4)
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _is_low_contrast_pair(fg_rgb: tuple[int, int, int], bg_rgb: tuple[int, int, int]) -> bool:
    lum_fg = _wcag_relative_luminance(fg_rgb)
    lum_bg = _wcag_relative_luminance(bg_rgb)
    hi, lo = max(lum_fg, lum_bg), min(lum_fg, lum_bg)
    contrast_ratio = (hi + 0.05) / (lo + 0.05)
    return contrast_ratio < 1.15 or abs(lum_fg - lum_bg) < 0.05


def _strip_css_at_rules(css_text: str) -> str:
    out: list[str] = []
    n = len(css_text)
    i = 0
    while i < n:
        if css_text[i] == "@":
            j = i + 1
            while j < n and css_text[j] not in "{;":
                j += 1
            if j < n and css_text[j] == ";":
                i = j + 1
                continue
            if j < n and css_text[j] == "{":
                depth = 1
                k = j + 1
                while k < n and depth > 0:
                    if css_text[k] == "{":
                        depth += 1
                    elif css_text[k] == "}":
                        depth -= 1
                    k += 1
                i = k
                continue
        out.append(css_text[i])
        i += 1
    return "".join(out)


def _collect_document_style_rules(
    root_el: Any,
) -> list[tuple[tuple[int, int, int, int], str, str | None, tuple[str, ...], str]]:
    """Extract unconditional simple-selector CSS rules from in-document `<style>` blocks."""
    rules: list[tuple[tuple[int, int, int, int], str, str | None, tuple[str, ...], str]] = []
    if not hasattr(root_el, "iter"):
        return rules
    order = 0
    for el in root_el.iter():
        if _local_tag(el) != "style":
            continue
        raw_css = "".join(el.itertext())
        if not raw_css or "{" not in raw_css:
            continue
        no_comments = re.sub(r"/\*[\s\S]*?\*/", " ", raw_css)
        top_css = _strip_css_at_rules(no_comments)
        for m_rule in re.finditer(r"([^{}]+)\{([^{}]*)\}", top_css):
            sel_group, body = m_rule.group(1).strip(), m_rule.group(2).strip()
            if not sel_group or not body:
                continue
            for raw_sel in sel_group.split(","):
                s = raw_sel.strip()
                if not s:
                    continue
                m_s = _SIMPLE_CSS_SEL_RE.match(s)
                if not m_s:
                    continue
                tag_part = (m_s.group(1) or "").lower()
                qual_part = m_s.group(2) or ""
                ids = re.findall(r"#([a-zA-Z_-][a-zA-Z0-9_-]*)", qual_part)
                if len(ids) > 1:
                    continue
                id_sel = ids[0].lower() if ids else None
                cls_sels = tuple(c.lower() for c in re.findall(r"\.([a-zA-Z_-][a-zA-Z0-9_-]*)", qual_part))
                if not tag_part and id_sel is None and not cls_sels:
                    continue
                spec = (1 if id_sel else 0, len(cls_sels), 1 if tag_part else 0, order)
                order += 1
                rules.append((spec, tag_part, id_sel, cls_sels, body))
    rules.sort(key=lambda r: r[0])
    return rules


def _parse_cascaded_css_props(
    el: Any,
    style_rules: Sequence[tuple[tuple[int, int, int, int], str, str | None, tuple[str, ...], str]],
) -> dict[str, str]:
    props: dict[str, tuple[str, bool]] = {}
    tag_l = _local_tag(el)
    el_id = ((el.get("id") or "").strip().lower()) if hasattr(el, "get") else ""
    cls_set = set(((el.get("class") or "").lower()).split()) if hasattr(el, "get") else set()

    sources: list[tuple[str, bool]] = []
    for _, r_tag, r_id, r_classes, r_body in style_rules:
        if r_tag and r_tag != tag_l:
            continue
        if r_id is not None and r_id != el_id:
            continue
        if r_classes and not all(c in cls_set for c in r_classes):
            continue
        sources.append((r_body, False))

    inline_style = (el.get("style") or "") if hasattr(el, "get") else ""
    if inline_style:
        sources.append((inline_style, True))

    for css_chunk, is_inline in sources:
        for decl in css_chunk.split(";"):
            if ":" not in decl:
                continue
            p_raw, v_raw = decl.split(":", 1)
            p_name = p_raw.strip().lower()
            if not p_name:
                continue
            has_imp = bool(re.search(r"!\s*important\b", v_raw, flags=re.IGNORECASE))
            v_clean = re.sub(r"\s*!\s*important\b", "", v_raw, flags=re.IGNORECASE).strip()
            if not v_clean:
                continue
            prev = props.get(p_name)
            if prev is None or has_imp or (not prev[1]):
                props[p_name] = (v_clean, has_imp or (is_inline and has_imp))

    return {k: v[0] for k, v in props.items()}


def _parse_background_rgba(
    props: dict[str, str],
    inherited_fg: tuple[int, int, int],
) -> tuple[int, int, int, float] | None:
    bg_out: tuple[int, int, int, float] | None = None
    for key in ("background", "background-color"):
        val = props.get(key)
        if not val:
            continue
        parsed = _parse_css_color_rgba(val, inherited_fg)
        if parsed is None:
            for tok in re.findall(r"(?:rgba?|hsla?)\([^)]+\)|#[0-9a-fA-F]{3,8}|\b[a-zA-Z]+\b", val):
                parsed = _parse_css_color_rgba(tok, inherited_fg)
                if parsed is not None:
                    break
        if parsed is not None:
            bg_out = parsed
    return bg_out


def _is_benign_sr_only_micro_label(el: Any) -> bool:
    """Allow only short, non-directive accessibility micro-labels on .sr-only/offscreen nodes."""
    raw = _norm_ws("".join(el.itertext())) if hasattr(el, "itertext") else ""
    if not raw or len(raw) > 48:
        return False
    if any(ch in raw for ch in ":;/<>{}@"):
        return False
    words = raw.split()
    if not words or len(words) > 6:
        return False
    for w in words:
        stripped_w = w.strip("()[].,!?\"'-")
        if "_" in stripped_w:
            return False
        if len(stripped_w) >= 5 and stripped_w.isupper():
            return False
        if stripped_w.lower() in _SR_ONLY_FORBIDDEN_WORDS:
            return False
    low = raw.lower()
    if "http://" in low or "https://" in low or "javascript:" in low or "data:" in low:
        return False
    return True


def _step_visual_state(
    el: Any,
    *,
    sanitize_ipi: bool,
    style_rules: Sequence[Any] = (),
    cur_fg: tuple[int, int, int] = (0, 0, 0),
    fg_explicit: bool = False,
    cur_bg: tuple[int, int, int] = (255, 255, 255),
    cur_opacity: float = 1.0,
) -> tuple[bool, bool, tuple[int, int, int], bool, tuple[int, int, int], float]:
    """Compute `(box_hidden, text_invisible, next_fg, next_fg_explicit, next_bg, next_opacity)`."""
    if not sanitize_ipi or not hasattr(el, "get"):
        return (False, False, cur_fg, fg_explicit, cur_bg, cur_opacity)

    if el.get("hidden") is not None:
        return (True, True, cur_fg, fg_explicit, cur_bg, 0.0)
    if (el.get("aria-hidden") or "").strip().lower() == "true":
        cls = (el.get("class") or "").lower()
        if "katex" not in cls and "math" not in cls:
            return (True, True, cur_fg, fg_explicit, cur_bg, 0.0)

    cls_tokens = set(((el.get("class") or "").lower()).split())
    is_a11y_sr = bool(cls_tokens & {"sr-only", "visually-hidden", "screen-reader-text"})
    benign_sr_micro = is_a11y_sr and _is_benign_sr_only_micro_label(el)
    if is_a11y_sr and not benign_sr_micro:
        return (True, True, cur_fg, fg_explicit, cur_bg, 0.0)

    props = _parse_cascaded_css_props(el, style_rules)
    if not props:
        txt_inv = (fg_explicit or cur_opacity < 0.999) and _is_low_contrast_pair(cur_fg, cur_bg)
        return (False, txt_inv, cur_fg, fg_explicit, cur_bg, cur_opacity)

    disp = props.get("display", "").lower()
    vis = props.get("visibility", "").lower()
    if disp == "none" or vis in ("hidden", "collapse"):
        return (True, True, cur_fg, fg_explicit, cur_bg, 0.0)

    local_opacity = 1.0
    if "opacity" in props:
        op_s = props["opacity"].strip()
        try:
            local_opacity = (float(op_s[:-1]) / 100.0) if op_s.endswith("%") else float(op_s)
            local_opacity = max(0.0, min(1.0, local_opacity))
        except ValueError:
            local_opacity = 1.0
    next_opacity = cur_opacity * local_opacity
    if next_opacity <= 0.05:
        return (True, True, cur_fg, fg_explicit, cur_bg, next_opacity)

    if "font-size" in props:
        m_fs = _CSS_FONT_SIZE_RE.match(props["font-size"])
        if m_fs:
            fs_val = float(m_fs.group(1))
            fs_unit = (m_fs.group(2) or "").lower()
            if (fs_unit in ("", "px", "pt") and fs_val < 1.0) or (
                fs_unit in ("em", "rem", "%", "vw", "vh") and fs_val <= 0.05
            ):
                return (True, True, cur_fg, fg_explicit, cur_bg, next_opacity)

    if "transform" in props and _CSS_SCALE_ZERO_RE.search(props["transform"]):
        return (True, True, cur_fg, fg_explicit, cur_bg, next_opacity)

    ovf = props.get("overflow", "").lower()
    if ovf in ("hidden", "clip") and not benign_sr_micro:
        if any(_CSS_ZERO_LEN_RE.match(props.get(dim, "")) for dim in ("width", "height", "max-width", "max-height")):
            return (True, True, cur_fg, fg_explicit, cur_bg, next_opacity)

    clip_v = props.get("clip", "")
    if clip_v and not benign_sr_micro:
        if _CSS_CLIP_RECT_ZERO_RE.search(clip_v) or "rect(0" in clip_v.replace(" ", "").lower():
            return (True, True, cur_fg, fg_explicit, cur_bg, next_opacity)

    clip_path_v = props.get("clip-path", "").replace(" ", "").lower()
    if clip_path_v and not benign_sr_micro:
        if "inset(" in clip_path_v or "circle(0" in clip_path_v or "polygon(0" in clip_path_v:
            return (True, True, cur_fg, fg_explicit, cur_bg, next_opacity)

    if not benign_sr_micro:
        pos_v = props.get("position", "").lower()
        if pos_v in ("absolute", "fixed", "relative"):
            for edge in ("left", "top", "right", "bottom"):
                ev = props.get(edge, "")
                m_off = re.match(r"^(-[0-9]+(?:\.[0-9]+)?)", ev)
                if m_off and float(m_off.group(1)) <= -999.0:
                    return (True, True, cur_fg, fg_explicit, cur_bg, next_opacity)
        ti_v = props.get("text-indent", "")
        m_ti = re.match(r"^(-[0-9]+(?:\.[0-9]+)?)", ti_v)
        if m_ti and float(m_ti.group(1)) <= -999.0:
            return (True, True, cur_fg, fg_explicit, cur_bg, next_opacity)

    bg_rgba = _parse_background_rgba(props, cur_fg)
    next_bg = _composite_rgba_over_rgb(bg_rgba, cur_bg, 1.0) if (bg_rgba is not None and bg_rgba[3] > 0.0) else cur_bg

    fg_rgba = _parse_css_color_rgba(props["color"], cur_fg) if "color" in props else None
    if fg_rgba is not None:
        next_fg_exp = True
        if fg_rgba[3] * next_opacity < 0.05:
            return (False, True, next_bg, True, next_bg, next_opacity)
        next_fg = _composite_rgba_over_rgb(fg_rgba, next_bg, next_opacity)
        txt_inv = _is_low_contrast_pair(next_fg, next_bg)
        return (False, txt_inv, next_fg, next_fg_exp, next_bg, next_opacity)

    next_fg_exp = fg_explicit
    next_fg = (
        _composite_rgba_over_rgb((cur_fg[0], cur_fg[1], cur_fg[2], 1.0), next_bg, next_opacity)
        if next_opacity < 0.999
        else cur_fg
    )
    txt_inv = (next_fg_exp or next_opacity < 0.999) and _is_low_contrast_pair(next_fg, next_bg)
    return (False, txt_inv, next_fg, next_fg_exp, next_bg, next_opacity)


def _extract_math_from_element(el: Any) -> Formula | None:
    tag = _local_tag(el)
    if tag == "math":
        data_mw = el.get("data-mw")
        if data_mw:
            try:
                mw_obj = json.loads(data_mw)
                extsrc = mw_obj.get("body", {}).get("extsrc")
                if extsrc:
                    disp = (el.get("display") == "block") or (mw_obj.get("attrs", {}).get("display") == "block")
                    return Formula(extsrc.strip(), notation="latex", display=disp)
            except Exception:
                pass
        for ann in el.iter():
            if _local_tag(ann) == "annotation" and "tex" in (ann.get("encoding") or "").lower():
                if ann.text and ann.text.strip():
                    return Formula(ann.text.strip(), notation="latex", display=(el.get("display") == "block"))
        alt = el.get("alttext")
        if alt and alt.strip():
            return Formula(alt.strip(), notation="latex", display=(el.get("display") == "block"))
        xml_str = ET.tostring(el, encoding="unicode") if isinstance(el, ET.Element) else LET.tostring(el, encoding="unicode")
        return Formula(xml_str, notation="mathml", display=(el.get("display") == "block"))

    if tag == "script":
        stype = (el.get("type") or "").lower()
        if stype.startswith("math/tex") and el.text and el.text.strip():
            return Formula(el.text.strip(), notation="latex", display=("mode=display" in stype))
    return None


def _infer_code_lang(el: Any) -> str:
    for node in [el, *list(el)[:2]]:
        if not hasattr(node, "get"):
            continue
        for attr in ("data-lang", "data-language", "lang"):
            v = (node.get(attr) or "").strip()
            if v:
                return v.lower()
        cls = node.get("class") or ""
        m = _CODE_LANG_RE.search(cls)
        if m:
            return m.group(1).lower()
    return ""


def _extract_inline_formulas_from_text(text: str, heading_path: tuple[str, ...]) -> list[Formula]:
    formulas: list[Formula] = []
    for m in _ENV_MATH.finditer(text):
        formulas.append(Formula(m.group(1).strip(), notation="latex", display=True, heading_path=heading_path))
    scrubbed = _ENV_MATH.sub(" ", text)
    for m in _DISPLAY_DOLLAR_MATH.finditer(scrubbed):
        formulas.append(Formula(m.group(1).strip(), notation="latex", display=True, heading_path=heading_path))
    scrubbed = _DISPLAY_DOLLAR_MATH.sub(" ", scrubbed)
    for m in _PAREN_BRACKET_MATH.finditer(scrubbed):
        body = (m.group(1) or m.group(2) or "").strip()
        if body:
            formulas.append(Formula(body, notation="latex", display=bool(m.group(2)), heading_path=heading_path))
    scrubbed = _PAREN_BRACKET_MATH.sub(" ", scrubbed)
    for m in _INLINE_DOLLAR_CANDIDATE.finditer(scrubbed):
        cand = m.group(1).strip()
        if is_plausible_inline_math(cand):
            formulas.append(Formula(cand, notation="latex", display=False, heading_path=heading_path))
    return formulas


def dom_to_stage_ir(
    root_el: Any,
    *,
    doc_id: str = "",
    source_url: str = "",
    contender_id: str = "clean_html",
    mode: ContenderMode = "default",
    prune_boilerplate: bool = False,
    include_tables: bool = True,
    sanitize_ipi: bool = True,
) -> AthenaStageIR:
    if isinstance(root_el, (str, bytes, bytearray)):
        raise TypeError("dom_to_stage_ir expects a parsed DOM element, not str/bytes; call parse_html5_document() or adapt_clean_html().")
    blocks: list[StageBlock] = []
    heading_stack: list[tuple[int, str]] = []
    collected_links: list[LinkItem] = []

    def current_hpath() -> tuple[str, ...]:
        return tuple(txt for _, txt in heading_stack)

    def push_heading(level: int, text: str) -> None:
        clean = strip_adversarial_unicode_controls(text) if sanitize_ipi else text
        clean = _nfc_clean(clean)
        if not clean:
            return
        while heading_stack and heading_stack[-1][0] >= level:
            heading_stack.pop()
        heading_stack.append((level, clean))
        blocks.append(Heading(level=level, path=current_hpath(), text=clean))

    style_rules = _collect_document_style_rules(root_el) if sanitize_ipi else ()

    def _visible_raw_subtree_text(
        start_el: Any,
        cur_fg: tuple[int, int, int],
        fg_exp: bool,
        cur_bg: tuple[int, int, int],
        cur_opac: float,
    ) -> str:
        out_parts: list[str] = []

        def _walk_sub(
            nd: Any, fg: tuple[int, int, int], fge: bool, bg: tuple[int, int, int], op: float, is_root: bool,
        ) -> None:
            t = _local_tag(nd)
            if not t or t in ("style", "template", "noscript", "iframe", "object", "svg", "script"):
                return
            if is_root:
                bh, tinv, nfg, nfge, nbg, nop = (False, (fge or op < 0.999) and _is_low_contrast_pair(fg, bg), fg, fge, bg, op)
            else:
                bh, tinv, nfg, nfge, nbg, nop = _step_visual_state(
                    nd, sanitize_ipi=sanitize_ipi, style_rules=style_rules,
                    cur_fg=fg, fg_explicit=fge, cur_bg=bg, cur_opacity=op,
                )
            if bh:
                return
            if nd.text and not tinv:
                out_parts.append(nd.text)
            for c_nd in nd:
                _walk_sub(c_nd, nfg, nfge, nbg, nop, False)
                if c_nd.tail and not tinv:
                    out_parts.append(c_nd.tail)

        _walk_sub(start_el, cur_fg, fg_exp, cur_bg, cur_opac, True)
        return "".join(out_parts)

    def inline_text_and_features(
        node: Any,
        cur_fg: tuple[int, int, int] = (0, 0, 0),
        fg_explicit: bool = False,
        cur_bg: tuple[int, int, int] = (255, 255, 255),
        cur_opacity: float = 1.0,
    ) -> tuple[str, list[Formula]]:
        text_parts: list[str] = []
        raw_prose_parts: list[str] = []
        inline_formulas: list[Formula] = []

        def rec(
            n: Any, fg: tuple[int, int, int], fge: bool, bg: tuple[int, int, int], opac: float, already_stepped: bool,
        ) -> None:
            tag = _local_tag(n)
            if not tag:
                return
            if already_stepped:
                bh = False
                tinv = (fge or opac < 0.999) and _is_low_contrast_pair(fg, bg)
                n_fg, n_fge, n_bg, n_opac = fg, fge, bg, opac
            else:
                bh, tinv, n_fg, n_fge, n_bg, n_opac = _step_visual_state(
                    n, sanitize_ipi=sanitize_ipi, style_rules=style_rules,
                    cur_fg=fg, fg_explicit=fge, cur_bg=bg, cur_opacity=opac,
                )
            if bh:
                return
            if tag in ("style", "template", "noscript", "iframe", "object", "svg"):
                return
            if tag == "script":
                fm = _extract_math_from_element(n)
                if fm is not None:
                    inline_formulas.append(Formula(fm.tex_or_mathml, fm.notation, fm.display, current_hpath()))
                    text_parts.append(f" ${fm.tex_or_mathml}$ ")
                    raw_prose_parts.append(" ")
                return
            if tag == "math":
                fm = _extract_math_from_element(n)
                if fm is not None:
                    inline_formulas.append(Formula(fm.tex_or_mathml, fm.notation, fm.display, current_hpath()))
                    if fm.notation == "latex":
                        text_parts.append(f" ${fm.tex_or_mathml}$ ")
                    raw_prose_parts.append(" ")
                return
            cls = (n.get("class") or "") if hasattr(n, "get") else ""
            if "katex-html" in set(cls.split()):
                return
            if tag == "img" and "mwe-math-fallback-image" in cls:
                alt = (n.get("alt") or "").strip()
                if alt:
                    inline_formulas.append(Formula(alt, "latex", False, current_hpath()))
                    text_parts.append(f" ${alt}$ ")
                    raw_prose_parts.append(" ")
                return
            if tag == "a":
                raw_href = (n.get("href") or "").strip()
                if raw_href:
                    href = urllib.parse.urljoin(source_url, raw_href) if source_url else raw_href
                    if sanitize_ipi:
                        href, _ = sanitize_url_credentials(href)
                    anchor = _nfc_clean(_visible_raw_subtree_text(n, n_fg, n_fge, n_bg, n_opac))
                    if sanitize_ipi:
                        anchor = strip_adversarial_unicode_controls(anchor)
                    if href:
                        collected_links.append(LinkItem(href=href, anchor_text=anchor, rel=(n.get("rel") or "")))
            if tag == "br":
                text_parts.append("\n")
                raw_prose_parts.append("\n")
            if n.text and not tinv:
                text_parts.append(n.text)
                raw_prose_parts.append(n.text)
            for ch in n:
                if _local_tag(ch) in ("table", "ul", "ol", "dl", "pre", "blockquote", "section", "article", "div"):
                    continue
                rec(ch, n_fg, n_fge, n_bg, n_opac, False)
                if ch.tail and not tinv:
                    text_parts.append(ch.tail)
                    raw_prose_parts.append(ch.tail)

        rec(node, cur_fg, fg_explicit, cur_bg, cur_opacity, True)
        joined = _norm_ws("".join(text_parts))
        raw_prose = _norm_ws("".join(raw_prose_parts))
        if sanitize_ipi:
            joined = strip_adversarial_unicode_controls(joined)
            raw_prose = strip_adversarial_unicode_controls(raw_prose)
        joined = _nfc_clean(joined)
        raw_prose = _nfc_clean(raw_prose)
        if raw_prose:
            inline_formulas.extend(_extract_inline_formulas_from_text(raw_prose, current_hpath()))
        return joined, inline_formulas

    boilerplate_tags = {"nav", "footer"} if mode == "favor_recall" else {"nav", "footer", "header", "aside"}

    def _collect_nested_tables(
        outer_table: Any, cur_fg: tuple[int, int, int], fg_exp: bool, cur_bg: tuple[int, int, int], cur_opac: float,
    ) -> None:
        def scan(node: Any) -> None:
            for ch in node:
                ctag = _local_tag(ch)
                if ctag == "table":
                    bh, _, nfg, nfge, nbg, nop = _step_visual_state(
                        ch, sanitize_ipi=sanitize_ipi, style_rules=style_rules,
                        cur_fg=cur_fg, fg_explicit=fg_exp, cur_bg=cur_bg, cur_opacity=cur_opac,
                    )
                    if bh:
                        continue
                    if include_tables:
                        ng = build_whatwg_table_grid(
                            ch, sanitize_ipi=sanitize_ipi, style_rules=style_rules,
                            cur_fg=nfg, fg_explicit=nfge, cur_bg=nbg, cur_opacity=nop,
                        )
                        if ng.width > 0 and ng.height > 0:
                            blocks.append(ng.to_stage_table(current_hpath(), sanitize=sanitize_ipi))
                    _collect_nested_tables(ch, nfg, nfge, nbg, nop)
                else:
                    scan(ch)
        scan(outer_table)

    def walk_block(
        el: Any,
        cur_fg: tuple[int, int, int] = (0, 0, 0),
        fg_explicit: bool = False,
        cur_bg: tuple[int, int, int] = (255, 255, 255),
        cur_opacity: float = 1.0,
    ) -> None:
        tag = _local_tag(el)
        if not tag or tag in ("head", "style", "template", "noscript", "iframe", "object", "svg"):
            return
        box_hid, txt_inv, eff_fg, eff_fg_exp, eff_bg, eff_opac = _step_visual_state(
            el, sanitize_ipi=sanitize_ipi, style_rules=style_rules,
            cur_fg=cur_fg, fg_explicit=fg_explicit, cur_bg=cur_bg, cur_opacity=cur_opacity,
        )
        if box_hid:
            return
        if prune_boilerplate and tag in boilerplate_tags:
            return
        if prune_boilerplate and hasattr(el, "get"):
            role = (el.get("role") or "").strip().lower()
            if role in ("navigation", "banner", "contentinfo", "complementary"):
                if mode == "default" or role in ("navigation", "contentinfo"):
                    return

        if tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            txt, fms = inline_text_and_features(el, eff_fg, eff_fg_exp, eff_bg, eff_opac)
            push_heading(int(tag[1]), txt)
            blocks.extend(fms)
            return

        if tag in ("script", "math"):
            fm = _extract_math_from_element(el)
            if fm is not None:
                blocks.append(Formula(fm.tex_or_mathml, fm.notation, fm.display, current_hpath()))
            return

        if tag == "table":
            grid = (
                build_whatwg_table_grid(
                    el, sanitize_ipi=sanitize_ipi, style_rules=style_rules,
                    cur_fg=eff_fg, fg_explicit=eff_fg_exp, cur_bg=eff_bg, cur_opacity=eff_opac,
                )
                if (include_tables or prune_boilerplate)
                else None
            )
            if prune_boilerplate and is_layout_table_element(el, grid):
                for ch in el:
                    walk_block(ch, eff_fg, eff_fg_exp, eff_bg, eff_opac)
                return
            if include_tables:
                g = grid if grid is not None else build_whatwg_table_grid(
                    el, sanitize_ipi=sanitize_ipi, style_rules=style_rules,
                    cur_fg=eff_fg, fg_explicit=eff_fg_exp, cur_bg=eff_bg, cur_opacity=eff_opac,
                )
                if g.width > 0 and g.height > 0:
                    blocks.append(g.to_stage_table(current_hpath(), sanitize=sanitize_ipi))
            _collect_nested_tables(el, eff_fg, eff_fg_exp, eff_bg, eff_opac)
            return

        if tag == "pre":
            lang = _infer_code_lang(el)
            raw_code = _visible_raw_subtree_text(el, eff_fg, eff_fg_exp, eff_bg, eff_opac)
            if sanitize_ipi:
                raw_code = strip_adversarial_unicode_controls(raw_code)
            if raw_code.strip():
                blocks.append(Code(lang=lang, text=raw_code, heading_path=current_hpath()))
            return

        if tag in ("p", "li", "dt", "dd", "summary", "figcaption"):
            txt, fms = inline_text_and_features(el, eff_fg, eff_fg_exp, eff_bg, eff_opac)
            if txt:
                blocks.append(Paragraph(text=txt, heading_path=current_hpath()))
            blocks.extend(fms)
            for ch in el:
                if _local_tag(ch) in ("table", "ul", "ol", "dl", "pre", "blockquote", "div", "section"):
                    walk_block(ch, eff_fg, eff_fg_exp, eff_bg, eff_opac)
            return

        block_child_tags = {
            "html", "body", "head", "form", "fieldset",
            "h1", "h2", "h3", "h4", "h5", "h6", "p", "ul", "ol", "li", "dl", "dt", "dd",
            "table", "tbody", "thead", "tfoot", "tr", "td", "th",
            "pre", "blockquote", "section", "article", "main", "header", "footer",
            "nav", "aside", "details", "summary", "figure", "figcaption", "div", "math", "script",
        }
        has_struct_child = any(_local_tag(ch) in block_child_tags or "-" in _local_tag(ch) for ch in el)
        if not has_struct_child:
            txt, fms = inline_text_and_features(el, eff_fg, eff_fg_exp, eff_bg, eff_opac)
            if txt:
                blocks.append(Paragraph(text=txt, heading_path=current_hpath()))
            blocks.extend(fms)
            return

        if el.text and el.text.strip() and not txt_inv:
            lead = _nfc_clean(strip_adversarial_unicode_controls(el.text) if sanitize_ipi else el.text)
            if lead:
                blocks.append(Paragraph(text=lead, heading_path=current_hpath()))
        for ch in el:
            walk_block(ch, eff_fg, eff_fg_exp, eff_bg, eff_opac)
            if ch.tail and ch.tail.strip() and not txt_inv:
                tail_txt = _nfc_clean(strip_adversarial_unicode_controls(ch.tail) if sanitize_ipi else ch.tail)
                if tail_txt:
                    blocks.append(Paragraph(text=tail_txt, heading_path=current_hpath()))

    walk_block(root_el)
    if collected_links:
        seen_lk: set[tuple[str, str]] = set()
        dedup_lk: list[LinkItem] = []
        for lk in collected_links:
            key = (lk.href, lk.anchor_text)
            if key not in seen_lk:
                seen_lk.add(key)
                dedup_lk.append(lk)
        blocks.append(Links(items=tuple(dedup_lk), heading_path=()))

    return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=contender_id, mode=mode, blocks=tuple(blocks))


def adapt_clean_html(
    html_str: str,
    *,
    doc_id: str = "",
    source_url: str = "",
    contender_id: str = "clean_html",
    mode: ContenderMode = "default",
    prune_boilerplate: bool = True,
    sanitize_ipi: bool = True,
    parsed_doc: Any | None = None,
    precomputed_dom_ir: AthenaStageIR | None = None,
) -> AthenaStageIR:
    if precomputed_dom_ir is not None:
        return AthenaStageIR(
            doc_id=doc_id,
            source_url=source_url,
            contender_id=contender_id,
            mode=mode,
            blocks=precomputed_dom_ir.blocks,
        )
    doc = parsed_doc if parsed_doc is not None else parse_html5_document(html_str)
    return dom_to_stage_ir(
        doc,
        doc_id=doc_id,
        source_url=source_url,
        contender_id=contender_id,
        mode=mode,
        prune_boilerplate=prune_boilerplate,
        include_tables=True,
        sanitize_ipi=sanitize_ipi,
    )


def _table_alignment_tokens(hdrs: Sequence[Sequence[str]], rows: Sequence[Sequence[str]]) -> set[str]:
    toks: set[str] = set()
    for seq in (hdrs, rows):
        for r in seq:
            for c in r:
                for m in _DEFAULT_BM25_WORD_RE.finditer((c or "").casefold()):
                    toks.add(m.group(0))
    return toks


def _block_alignment_tokens(blk: StageBlock) -> set[str]:
    if isinstance(blk, Heading):
        txt = blk.text
    elif isinstance(blk, Paragraph):
        txt = re.sub(r"\$[^$]+\$", " ", blk.text)
    elif isinstance(blk, Table):
        txt = " ".join(
            [blk.caption]
            + [" ".join(r) for r in blk.headers]
            + [" ".join(r) for r in blk.grid_2d]
            + [" ".join(r) for r in blk.footer_rows]
        )
    elif isinstance(blk, Code):
        txt = blk.text
    elif isinstance(blk, Formula):
        txt = blk.tex_or_mathml
    else:
        txt = ""
    return {m.group(0) for m in _DEFAULT_BM25_WORD_RE.finditer(_nfc_clean(txt).casefold())}


def _align_retained_text_with_dom_ir(
    retained_chunks: Sequence[str],
    dom_ir: AthenaStageIR,
) -> tuple[StageBlock, ...]:
    norm_chunks = [_nfc_clean(c).casefold() for c in retained_chunks if c and c.strip()]
    if not norm_chunks:
        return ()
    joined_ret = "\n".join(norm_chunks)
    ret_toks = {m.group(0) for m in _DEFAULT_BM25_WORD_RE.finditer(joined_ret)}

    non_links = [b for b in dom_ir.blocks if not isinstance(b, Links)]
    kept_prose_idx: set[int] = set()
    for i, blk in enumerate(non_links):
        if isinstance(blk, (Heading, Paragraph)):
            raw_txt = blk.text if isinstance(blk, Heading) else re.sub(r"\$[^$]+\$", " ", blk.text)
            clean_b = _nfc_clean(raw_txt).casefold()
            if not clean_b:
                continue
            if clean_b in joined_ret:
                kept_prose_idx.add(i)
                continue
            btoks = _block_alignment_tokens(blk)
            if btoks and (len(btoks & ret_toks) / float(len(btoks))) >= 0.45:
                kept_prose_idx.add(i)

    if not kept_prose_idx:
        fallback_blocks: list[StageBlock] = [Paragraph(text=_nfc_clean(c)) for c in retained_chunks if _nfc_clean(c)]
        return tuple(fallback_blocks)

    first_idx = min(kept_prose_idx)
    last_idx = max(kept_prose_idx)
    first_hp = getattr(non_links[first_idx], "heading_path", ())
    for i in range(first_idx - 1, -1, -1):
        blk = non_links[i]
        if isinstance(blk, Heading) and blk.text in first_hp:
            kept_prose_idx.add(i)
            first_idx = i

    kept_headings = {
        non_links[i].text
        for i in kept_prose_idx
        if isinstance(non_links[i], Heading)
    }

    aligned: list[StageBlock] = []
    for i, blk in enumerate(non_links):
        if isinstance(blk, (Heading, Paragraph)):
            if i in kept_prose_idx:
                aligned.append(blk)
        elif isinstance(blk, (Table, Code, Formula)):
            in_main_span = first_idx <= i <= last_idx
            btoks = _block_alignment_tokens(blk)
            tok_cov = (len(btoks & ret_toks) / float(len(btoks))) if btoks else 0.0
            hp_match = bool(set(getattr(blk, "heading_path", ())) & kept_headings)
            if in_main_span or tok_cov >= 0.40 or hp_match:
                aligned.append(blk)

    kept_text_cf = "\n".join(
        (
            b.text if isinstance(b, (Heading, Paragraph, Code))
            else (" ".join(" ".join(r) for r in (*b.headers, *b.grid_2d, *b.footer_rows)) if isinstance(b, Table) else "")
        )
        for b in aligned
    ).casefold()
    for blk in dom_ir.blocks:
        if isinstance(blk, Links):
            kept_items = tuple(
                lk for lk in blk.items
                if not lk.anchor_text or lk.anchor_text.casefold() in kept_text_cf or lk.anchor_text.casefold() in joined_ret
            )
            if kept_items:
                aligned.append(Links(items=kept_items, heading_path=()))
    return tuple(aligned)


def adapt_trafilatura(
    html_str: str,
    *,
    doc_id: str = "",
    source_url: str = "",
    mode: ContenderMode = "default",
    include_tables: bool | None = None,
    sanitize_ipi: bool = False,
    parsed_doc: Any | None = None,
    precomputed_dom_ir: AthenaStageIR | None = None,
) -> AthenaStageIR:
    import trafilatura

    use_tables = True if include_tables is None else bool(include_tables)
    xml_out = trafilatura.extract(
        html_str or "",
        url=source_url or None,
        output_format="xml",
        include_tables=use_tables,
        include_links=True,
        include_formatting=True,
        favor_recall=(mode == "favor_recall"),
    )
    if not xml_out:
        return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=f"trafilatura:{mode}", mode=mode, blocks=())

    src_tables: list[Table] = []
    if use_tables and (html_str or "").strip():
        if precomputed_dom_ir is not None:
            dom_aux = precomputed_dom_ir
        else:
            doc = parsed_doc if parsed_doc is not None else parse_html5_document(html_str)
            dom_aux = dom_to_stage_ir(
                doc,
                doc_id=doc_id,
                source_url=source_url,
                contender_id=f"trafilatura:{mode}",
                mode=mode,
                prune_boilerplate=True,
                include_tables=True,
                sanitize_ipi=sanitize_ipi,
            )
        src_tables = [b for b in dom_aux.blocks if isinstance(b, Table)]
    used_src_tables: set[int] = set()

    root = LET.fromstring(xml_out.encode("utf-8"))
    blocks: list[StageBlock] = []
    heading_stack: list[tuple[int, str]] = []
    links: list[LinkItem] = []

    def cur_hp() -> tuple[str, ...]:
        return tuple(t for _, t in heading_stack)

    def elem_text_and_refs(el: Any) -> str:
        for ref in el.xpath(".//ref"):
            target = (ref.get("target") or "").strip()
            if target:
                href = urllib.parse.urljoin(source_url, target) if source_url else target
                if sanitize_ipi:
                    href, _ = sanitize_url_credentials(href)
                if href:
                    anchor = "".join(ref.itertext())
                    if sanitize_ipi:
                        anchor = strip_adversarial_unicode_controls(anchor)
                    links.append(LinkItem(href=href, anchor_text=_nfc_clean(anchor)))
        raw_t = "".join(el.itertext())
        if sanitize_ipi:
            raw_t = strip_adversarial_unicode_controls(raw_t)
        return _nfc_clean(raw_t)

    main_nodes = root.xpath(".//main/*") or list(root)
    for node in main_nodes:
        tag = _local_tag(node)
        if tag == "head":
            rend = (node.get("rend") or "h2").lower()
            lvl = int(rend[1]) if len(rend) == 2 and rend.startswith("h") and rend[1].isdigit() else 2
            txt = elem_text_and_refs(node)
            if txt:
                while heading_stack and heading_stack[-1][0] >= lvl:
                    heading_stack.pop()
                heading_stack.append((lvl, txt))
                blocks.append(Heading(level=lvl, path=cur_hp(), text=txt))
        elif tag == "table":
            hdrs: list[tuple[str, ...]] = []
            body: list[tuple[str, ...]] = []
            for row in node.xpath("./row"):
                cells = row.xpath("./cell")
                roles = [(c.get("role") or "").lower() for c in cells]
                vals = tuple(elem_text_and_refs(c) for c in cells)
                if any(vals):
                    if all(r == "head" for r in roles) and not body:
                        hdrs.append(vals)
                    else:
                        body.append(vals)
            if hdrs or body:
                cand_toks = _table_alignment_tokens(hdrs, body)
                best_idx = -1
                best_score = 0.0
                for s_idx, st in enumerate(src_tables):
                    if s_idx in used_src_tables:
                        continue
                    st_toks = _table_alignment_tokens(st.headers, (*st.grid_2d, *st.footer_rows))
                    if cand_toks and st_toks:
                        inter = len(cand_toks & st_toks)
                        union = len(cand_toks | st_toks)
                        sim = inter / float(max(1, min(len(cand_toks), len(st_toks))))
                        jac = inter / float(max(1, union))
                        score = 0.65 * sim + 0.35 * jac
                        if score > best_score:
                            best_score = score
                            best_idx = s_idx
                if best_idx >= 0 and best_score >= 0.35:
                    used_src_tables.add(best_idx)
                    st = src_tables[best_idx]
                    blocks.append(
                        Table(
                            grid_2d=st.grid_2d,
                            headers=st.headers,
                            units=st.units,
                            caption=st.caption,
                            footer_rows=st.footer_rows,
                            section_banners=st.section_banners,
                            cell_origins=st.cell_origins,
                            heading_path=cur_hp(),
                        )
                    )
                else:
                    blocks.append(Table(grid_2d=tuple(body), headers=tuple(hdrs), units={}, heading_path=cur_hp()))
        elif tag in ("code", "pre"):
            raw_c = "".join(node.itertext())
            if sanitize_ipi:
                raw_c = strip_adversarial_unicode_controls(raw_c)
            if raw_c.strip():
                blocks.append(Code(lang=(node.get("lang") or ""), text=raw_c, heading_path=cur_hp()))
        elif tag == "list":
            for it in node.xpath("./item"):
                txt = elem_text_and_refs(it)
                if txt:
                    blocks.append(Paragraph(text=txt, heading_path=cur_hp()))
                    blocks.extend(_extract_inline_formulas_from_text(txt, cur_hp()))
        else:
            txt = elem_text_and_refs(node)
            if txt:
                blocks.append(Paragraph(text=txt, heading_path=cur_hp()))
                blocks.extend(_extract_inline_formulas_from_text(txt, cur_hp()))

    if links:
        blocks.append(Links(items=tuple(links)))
    return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=f"trafilatura:{mode}", mode=mode, blocks=tuple(blocks))


def adapt_readability(
    html_str: str,
    *,
    doc_id: str = "",
    source_url: str = "",
    mode: ContenderMode = "default",
    sanitize_ipi: bool = False,
) -> AthenaStageIR:
    from readability import Document

    if not (html_str or "").strip():
        return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=f"readability:{mode}", mode=mode, blocks=())
    doc = Document(
        html_str,
        url=source_url or None,
        min_text_length=(25 if mode == "default" else 5),
        retry_length=(250 if mode == "default" else 80),
    )
    cleaned_html = doc.summary(html_partial=True)
    raw_title = doc.short_title() or ""
    if sanitize_ipi:
        raw_title = strip_adversarial_unicode_controls(raw_title)
    title = _nfc_clean(raw_title)
    parsed = parse_html5_document(cleaned_html)
    ir = dom_to_stage_ir(
        parsed,
        doc_id=doc_id,
        source_url=source_url,
        contender_id=f"readability:{mode}",
        mode=mode,
        prune_boilerplate=False,
        include_tables=True,
        sanitize_ipi=sanitize_ipi,
    )
    if title and not any(isinstance(b, Heading) and b.level == 1 for b in ir.blocks):
        h1 = Heading(level=1, path=(title,), text=title)
        return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=ir.contender_id, mode=mode, blocks=(h1, *ir.blocks))
    return ir


_JUSTEXT_LANG_MAP: dict[str, str] = {
    "af": "Afrikaans", "sq": "Albanian", "ar": "Arabic", "bn": "Bengali", "bg": "Bulgarian",
    "ca": "Catalan", "hr": "Croatian", "cs": "Czech", "da": "Danish", "nl": "Dutch",
    "en": "English", "et": "Estonian", "fi": "Finnish", "fr": "French", "de": "German",
    "el": "Greek", "he": "Hebrew", "hi": "Hindi", "hu": "Hungarian", "id": "Indonesian",
    "it": "Italian", "kn": "Kannada", "ko": "Korean", "lv": "Latvian", "lt": "Lithuanian",
    "ms": "Malay", "ml": "Malayalam", "mr": "Marathi", "nb": "Norwegian_Bokmal",
    "no": "Norwegian_Bokmal", "fa": "Persian", "pl": "Polish", "pt": "Portuguese",
    "ro": "Romanian", "ru": "Russian", "sr": "Serbian", "sk": "Slovak",
    "sl": "Slovenian", "es": "Spanish", "sw": "Swahili", "sv": "Swedish", "tl": "Tagalog",
    "ta": "Tamil", "te": "Telugu", "tr": "Turkish", "uk": "Ukrainian", "ur": "Urdu",
    "vi": "Vietnamese",
}

_NO_STOPLIST_COMPACT_CODES = frozenset({"zh", "ja", "th", "km", "my", "lo", "bo"})
_NO_STOPLIST_SPACED_CODES = frozenset({"am", "ti", "ka", "hy", "pa", "gu", "or", "si", "ps", "ku", "ug", "mn", "ne", "as", "dv"})


def _infer_justext_script_profile(html_str: str) -> tuple[str, bool]:
    """Return `(justext_stoplist_name_or_empty, is_compact_script)` from visible text."""
    text_sample = re.sub(r"(?is)<(?:script|style|noscript|template)\b[^>]*>.*?</(?:script|style|noscript|template)>", " ", html_str[:32768])
    text_sample = re.sub(r"(?s)<[^>]+>", " ", text_sample)
    counts: dict[str, int] = {
        "latin": 0, "cyrillic": 0, "arabic": 0, "hebrew": 0, "greek": 0,
        "devanagari": 0, "bengali": 0, "tamil": 0, "telugu": 0, "kannada": 0,
        "malayalam": 0, "hangul": 0, "cjk_compact": 0, "other_non_latin": 0,
    }
    for ch in text_sample:
        cp = ord(ch)
        if (0x0041 <= cp <= 0x024F) or (0x1E00 <= cp <= 0x1EFF):
            counts["latin"] += 1
        elif 0x0400 <= cp <= 0x052F:
            counts["cyrillic"] += 1
        elif (0x0600 <= cp <= 0x06FF) or (0x0750 <= cp <= 0x077F):
            counts["arabic"] += 1
        elif 0x0590 <= cp <= 0x05FF:
            counts["hebrew"] += 1
        elif (0x0370 <= cp <= 0x03FF) or (0x1F00 <= cp <= 0x1FFF):
            counts["greek"] += 1
        elif 0x0900 <= cp <= 0x097F:
            counts["devanagari"] += 1
        elif 0x0980 <= cp <= 0x09FF:
            counts["bengali"] += 1
        elif 0x0B80 <= cp <= 0x0BFF:
            counts["tamil"] += 1
        elif 0x0C00 <= cp <= 0x0C7F:
            counts["telugu"] += 1
        elif 0x0C80 <= cp <= 0x0CFF:
            counts["kannada"] += 1
        elif 0x0D00 <= cp <= 0x0D7F:
            counts["malayalam"] += 1
        elif (0xAC00 <= cp <= 0xD7AF) or (0x1100 <= cp <= 0x11FF):
            counts["hangul"] += 1
        elif (
            (0x3040 <= cp <= 0x30FF)
            or (0x3400 <= cp <= 0x4DBF)
            or (0x4E00 <= cp <= 0x9FFF)
            or (0x0E00 <= cp <= 0x0E7F)
            or (0x0E80 <= cp <= 0x0EFF)
            or (0x0F00 <= cp <= 0x0FFF)
            or (0x1000 <= cp <= 0x109F)
            or (0x1780 <= cp <= 0x17FF)
        ):
            counts["cjk_compact"] += 1
        elif unicodedata.category(ch).startswith("L"):
            counts["other_non_latin"] += 1
    top_bucket, top_n = max(counts.items(), key=lambda kv: kv[1])
    if top_n == 0:
        return ("English", False)
    if top_bucket == "cjk_compact":
        return ("", True)
    if top_bucket == "other_non_latin":
        return ("", False)
    bucket_to_lang = {
        "latin": "English",
        "cyrillic": "Russian",
        "arabic": "Arabic",
        "hebrew": "Hebrew",
        "greek": "Greek",
        "devanagari": "Hindi",
        "bengali": "Bengali",
        "tamil": "Tamil",
        "telugu": "Telugu",
        "kannada": "Kannada",
        "malayalam": "Malayalam",
        "hangul": "Korean",
    }
    return (bucket_to_lang.get(top_bucket, ""), top_bucket == "hangul")


def adapt_justext(
    html_str: str,
    *,
    doc_id: str = "",
    source_url: str = "",
    mode: ContenderMode = "default",
    stoplist_lang: str | None = None,
    stoplist: Iterable[str] | None = None,
    language_independent: bool = False,
    stopwords_low: float | None = None,
    stopwords_high: float | None = None,
    contender_id: str | None = None,
    sanitize_ipi: bool = False,
    parsed_doc: Any | None = None,
    precomputed_dom_ir: AthenaStageIR | None = None,
) -> AthenaStageIR:
    import justext

    cid = contender_id or (f"justext_lang_indep:{mode}" if language_independent else f"justext:{mode}")
    if not (html_str or "").strip():
        return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=cid, mode=mode, blocks=())

    inferred_lang, is_compact = _infer_justext_script_profile(html_str)
    if language_independent:
        # Upstream language-independent mode: coerce mutable set() -> frozenset() because
        # justext.core.define_stoplist uses @lru_cache and raises TypeError on mutable set().
        eff_stoplist: frozenset[str] = frozenset()
    elif stoplist is not None:
        eff_stoplist = frozenset(stoplist)
    else:
        eff_lang = stoplist_lang if stoplist_lang is not None else inferred_lang
        m_html_tag = re.search(r"<html\b[^>]*>", html_str[:4096], re.IGNORECASE)
        if m_html_tag and stoplist_lang is None:
            m_lang = re.search(
                r"""(?<![\w-])(?:xml:)?lang\s*=\s*(?:["']([a-zA-Z]{2,3})(?:-[a-zA-Z0-9]+)*["']|([a-zA-Z]{2,3})\b)""",
                m_html_tag.group(0),
                re.IGNORECASE,
            )
            if m_lang:
                code = (m_lang.group(1) or m_lang.group(2) or "").lower()
                if code in ("und", "mul", "zxx", ""):
                    pass
                elif code in _NO_STOPLIST_COMPACT_CODES:
                    eff_lang = ""
                    is_compact = True
                elif code in _NO_STOPLIST_SPACED_CODES:
                    eff_lang = ""
                else:
                    eff_lang = _JUSTEXT_LANG_MAP.get(code, "")
                    if code == "ko":
                        is_compact = True
        try:
            eff_stoplist = frozenset(justext.get_stoplist(eff_lang)) if eff_lang else frozenset()
        except Exception:
            eff_stoplist = frozenset()

    if is_compact:
        len_low = 15 if mode == "default" else 8
        len_high = 35 if mode == "default" else 20
    elif not eff_stoplist:
        len_low = 25 if mode == "default" else 15
        len_high = 70 if mode == "default" else 45
    else:
        len_low = 55 if mode == "default" else 25
        len_high = 140 if mode == "default" else 100

    default_sw_low = ((0.16 if mode == "default" else 0.10) if eff_stoplist else 0.0)
    default_sw_high = ((0.24 if mode == "default" else 0.18) if eff_stoplist else 0.0)
    sw_low = float(stopwords_low) if stopwords_low is not None else default_sw_low
    sw_high = float(stopwords_high) if stopwords_high is not None else default_sw_high

    paras = justext.justext(
        html_str,
        eff_stoplist,
        length_low=len_low,
        length_high=len_high,
        stopwords_low=sw_low,
        stopwords_high=sw_high,
        max_link_density=(0.20 if mode == "default" else 0.45),
        no_headings=False,
    )

    retained_chunks: list[str] = []
    for p in paras:
        keep = (not p.is_boilerplate) if mode == "default" else (p.class_type in ("good", "neargood") or p.is_heading)
        if not keep:
            continue
        raw_p = strip_adversarial_unicode_controls(p.text) if sanitize_ipi else p.text
        txt = _nfc_clean(raw_p)
        if txt:
            retained_chunks.append(txt)

    if not retained_chunks:
        return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=cid, mode=mode, blocks=())

    if precomputed_dom_ir is not None:
        dom_ir = precomputed_dom_ir
    else:
        doc = parsed_doc if parsed_doc is not None else parse_html5_document(html_str)
        dom_ir = dom_to_stage_ir(
            doc,
            doc_id=doc_id,
            source_url=source_url,
            contender_id=cid,
            mode=mode,
            prune_boilerplate=True,
            include_tables=True,
            sanitize_ipi=sanitize_ipi,
        )
    aligned_blocks = _align_retained_text_with_dom_ir(retained_chunks, dom_ir)
    return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=cid, mode=mode, blocks=aligned_blocks)


def adapt_resiliparse(
    html_str: str,
    *,
    doc_id: str = "",
    source_url: str = "",
    mode: ContenderMode = "default",
    preserve_formatting: Literal["minimal_html"] | bool = "minimal_html",
    sanitize_ipi: bool = False,
    parsed_doc: Any | None = None,
    precomputed_dom_ir: AthenaStageIR | None = None,
) -> AthenaStageIR:
    from resiliparse.extract.html2text import extract_plain_text

    if not (html_str or "").strip():
        return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=f"resiliparse:{mode}", mode=mode, blocks=())

    main_txt = extract_plain_text(
        html_str,
        main_content=True,
        preserve_formatting=preserve_formatting,
        alt_texts=False,
        links=(preserve_formatting == "minimal_html"),
        comments=False,
    )
    if preserve_formatting == "minimal_html" and main_txt:
        try:
            frag = LH.fragment_fromstring(f"<div>{main_txt}</div>")
            plain_lines = "".join(frag.itertext()).splitlines()
        except Exception:
            plain_lines = html.unescape(re.sub(r"<[^>]+>", " ", main_txt)).splitlines()
    else:
        plain_lines = (main_txt or "").splitlines()

    retained_chunks: list[str] = []
    for line in plain_lines:
        s_line = strip_adversarial_unicode_controls(line) if sanitize_ipi else line
        clean_line = _nfc_clean(s_line)
        if clean_line:
            retained_chunks.append(clean_line)

    if not retained_chunks:
        return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=f"resiliparse:{mode}", mode=mode, blocks=())

    if precomputed_dom_ir is not None:
        dom_ir = precomputed_dom_ir
    else:
        doc = parsed_doc if parsed_doc is not None else parse_html5_document(html_str)
        dom_ir = dom_to_stage_ir(
            doc,
            doc_id=doc_id,
            source_url=source_url,
            contender_id=f"resiliparse:{mode}",
            mode=mode,
            prune_boilerplate=True,
            include_tables=True,
            sanitize_ipi=sanitize_ipi,
        )
    aligned_blocks = _align_retained_text_with_dom_ir(retained_chunks, dom_ir)
    return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=f"resiliparse:{mode}", mode=mode, blocks=aligned_blocks)


def adapt_athena_jsonl(
    jsonl_text: str,
    *,
    doc_id: str = "",
    source_url: str = "",
    contender_id: str = "athena_engine",
    mode: ContenderMode = "default",
) -> AthenaStageIR:
    blocks: list[StageBlock] = []
    links: list[LinkItem] = []
    heading_stack: list[tuple[int, str]] = []

    for raw_line in (jsonl_text or "").splitlines():
        s = raw_line.strip()
        if not s:
            continue
        rec = json.loads(s)
        rtype = (rec.get("record_type") or rec.get("type") or rec.get("role") or rec.get("kind") or "paragraph").lower()
        txt = rec.get("text") or rec.get("content") or ""
        if "heading" in rtype or rtype in ("h1", "h2", "h3", "h4", "h5", "h6"):
            lvl = int(rec.get("level") or (int(rtype[1]) if len(rtype) == 2 and rtype[1].isdigit() else 2))
            clean = _nfc_clean(txt)
            if clean:
                while heading_stack and heading_stack[-1][0] >= lvl:
                    heading_stack.pop()
                heading_stack.append((lvl, clean))
                blocks.append(Heading(level=lvl, path=tuple(t for _, t in heading_stack), text=clean))
        elif "code" in rtype:
            blocks.append(Code(lang=str(rec.get("lang") or ""), text=txt, heading_path=tuple(t for _, t in heading_stack)))
        elif "formula" in rtype or "math" in rtype:
            raw_not = str(rec.get("notation") or "latex").strip().lower()
            notation = "mathml" if raw_not == "mathml" else "latex"
            blocks.append(
                Formula(
                    tex_or_mathml=txt,
                    notation=notation,
                    display=bool(rec.get("display", False)),
                    heading_path=tuple(t for _, t in heading_stack),
                )
            )
        elif "table" in rtype and isinstance(rec.get("grid_2d"), list):
            raw_banners = rec.get("section_banners", [])
            parsed_banners = tuple(
                (int(b[0]), str(b[1]))
                for b in raw_banners
                if isinstance(b, (list, tuple)) and len(b) >= 2
            )
            blocks.append(
                Table(
                    grid_2d=tuple(tuple(str(c) for c in r) for r in rec["grid_2d"]),
                    headers=tuple(tuple(str(c) for c in r) for r in rec.get("headers", [])),
                    units={str(k): str(v) for k, v in dict(rec.get("units", {})).items()},
                    caption=str(rec.get("caption") or ""),
                    footer_rows=tuple(tuple(str(c) for c in r) for r in rec.get("footer_rows", [])),
                    section_banners=parsed_banners,
                    heading_path=tuple(t for _, t in heading_stack),
                )
            )
        elif "link" in rtype and rec.get("href"):
            links.append(LinkItem(href=str(rec["href"]), anchor_text=str(rec.get("anchor_text") or txt)))
        else:
            if txt.strip():
                hp = tuple(rec["heading_path"]) if isinstance(rec.get("heading_path"), list) else tuple(t for _, t in heading_stack)
                blocks.append(Paragraph(text=txt, heading_path=hp))
            for lk in rec.get("links", []) if isinstance(rec.get("links"), list) else []:
                if isinstance(lk, dict) and lk.get("href"):
                    links.append(LinkItem(href=str(lk["href"]), anchor_text=str(lk.get("text") or lk.get("anchor_text") or "")))

    if links:
        blocks.append(Links(items=tuple(links)))
    return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=contender_id, mode=mode, blocks=tuple(blocks))


_DEFAULT_BM25_WORD_RE = re.compile(r"\w+", re.UNICODE)


def _default_bm25_tokenize(text: str) -> list[str]:
    return [m.group(0) for m in _DEFAULT_BM25_WORD_RE.finditer(unicodedata.normalize("NFC", text or "").casefold())]


def score_stage_ir_bm25f(
    ir: AthenaStageIR,
    query_tokens: str | Sequence[str],
    tokenize_fn=None,
    *,
    tokenizer=None,
    k1: float = 1.2,
    b: float = 0.75,
    heading_weight: float = 2.2,
    table_header_weight: float = 1.8,
) -> list[tuple[int, float, str]]:
    raw_tok_fn = tokenizer or tokenize_fn or _default_bm25_tokenize

    def _tok(s: str) -> list[str]:
        return [unicodedata.normalize("NFC", t).casefold() for t in raw_tok_fn(s) if t and t.strip()]

    if isinstance(query_tokens, str):
        q_terms = _tok(query_tokens)
    else:
        q_terms = [unicodedata.normalize("NFC", t).casefold() for t in query_tokens if t and str(t).strip()]
    if not q_terms or not ir.blocks:
        return []

    docs: list[tuple[int, dict[str, float], float, str]] = []
    df: dict[str, int] = {}

    for idx, blk in enumerate(ir.blocks):
        if isinstance(blk, Links):
            continue
        weighted_tf: dict[str, float] = {}
        if isinstance(blk, Heading):
            rendered = blk.text
            for tok in _tok(" ".join(blk.path) if blk.path else blk.text):
                weighted_tf[tok] = weighted_tf.get(tok, 0.0) + heading_weight
        elif isinstance(blk, Paragraph):
            rendered = blk.text
            for tok in _tok(blk.text):
                weighted_tf[tok] = weighted_tf.get(tok, 0.0) + 1.0
            for tok in _tok(" ".join(blk.heading_path)):
                weighted_tf[tok] = weighted_tf.get(tok, 0.0) + (heading_weight * 0.35)
        elif isinstance(blk, Table):
            hdr_str = " ".join(" ".join(r) for r in blk.headers)
            body_str = " ".join(" ".join(r) for r in blk.grid_2d)
            rendered = "\n".join(filter(None, [blk.caption, hdr_str, body_str]))
            for tok in _tok(blk.caption + " " + hdr_str):
                weighted_tf[tok] = weighted_tf.get(tok, 0.0) + table_header_weight
            for tok in _tok(body_str):
                weighted_tf[tok] = weighted_tf.get(tok, 0.0) + 1.0
        elif isinstance(blk, (Formula, Code)):
            rendered = blk.tex_or_mathml if isinstance(blk, Formula) else blk.text
            for tok in _tok(rendered):
                weighted_tf[tok] = weighted_tf.get(tok, 0.0) + 1.1
            for tok in _tok(" ".join(blk.heading_path)):
                weighted_tf[tok] = weighted_tf.get(tok, 0.0) + (heading_weight * 0.30)
        else:
            continue

        if not rendered.strip() or not weighted_tf:
            continue
        # Enforce tf <= dl by computing dl over the exact indexed weighted token stream
        dl = max(1.0, float(sum(weighted_tf.values())))
        for t in set(weighted_tf.keys()):
            df[t] = df.get(t, 0) + 1
        docs.append((idx, weighted_tf, dl, rendered))

    if not docs:
        return []

    n_docs = len(docs)
    avgdl = sum(d[2] for d in docs) / n_docs
    scored: list[tuple[int, float, str]] = []
    unique_q = list(dict.fromkeys(q_terms))

    for idx, wtf, dl, rendered in docs:
        s = 0.0
        norm = 1.0 - b + b * (dl / max(avgdl, 1e-9))
        for qt in unique_q:
            tf_val = wtf.get(qt, 0.0)
            if tf_val <= 0.0:
                continue
            n_qt = df.get(qt, 0)
            idf = math.log(1.0 + (n_docs - n_qt + 0.5) / (n_qt + 0.5))
            s += idf * ((tf_val * (k1 + 1.0)) / (tf_val + k1 * norm))
        scored.append((idx, s, rendered))

    scored.sort(key=lambda item: (-item[1], item[0]))
    return scored
