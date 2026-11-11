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
import lxml.etree as LET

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


def strip_adversarial_unicode_controls(text: str) -> str:
    """Remove invisible Unicode Tags (U+E0000..U+E007F), Bidi Trojan overrides, and Variation Selector smuggling."""
    if not text:
        return ""
    out_chars: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            continue
        if 0xE0100 <= cp <= 0xE01EF:
            continue
        if cp in (0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069):
            continue
        if cp in (0x200B, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF):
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


def _cell_text_isolating_nested_tables(cell_el: Any) -> str:
    chunks: list[str] = []

    def walk(node: Any) -> None:
        tag = _local_tag(node)
        if not tag:
            return
        if tag in ("table", "script", "style", "template", "noscript"):
            return
        cls = (node.get("class") or "") if hasattr(node, "get") else ""
        if "katex-html" in cls.split():
            return
        if node.text:
            chunks.append(node.text)
        for child in node:
            walk(child)
            if child.tail:
                chunks.append(child.tail)

    walk(cell_el)
    return _nfc_clean(" ".join(chunks))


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

        units: dict[str, str] = {}
        if self.caption:
            m_cap = _UNIT_IN_HEADER.search(self.caption)
            if m_cap:
                units["__table__"] = (m_cap.group(1) or m_cap.group(2) or "").strip()
        if headers:
            for col_i in range(self.width):
                col_chain = [h[col_i] for h in headers if col_i < len(h) and h[col_i]]
                dedup_chain: list[str] = []
                for lbl in col_chain:
                    if not dedup_chain or dedup_chain[-1] != lbl:
                        dedup_chain.append(lbl)
                joined = " :: ".join(dedup_chain)
                m_u = _UNIT_IN_HEADER.search(joined)
                if m_u and joined:
                    units[joined] = (m_u.group(1) or m_u.group(2) or "").strip()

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


def build_whatwg_table_grid(table_el: Any, *, max_safety_slots: int = 2_000_000) -> WhatwgTableGrid:
    caption_text = ""
    thead_groups: list[list[Any]] = []
    tbody_groups: list[list[Any]] = []
    pending_tfoots: list[list[Any]] = []
    implicit_trs: list[Any] = []

    def flush_implicit() -> None:
        nonlocal implicit_trs
        if implicit_trs:
            tbody_groups.append(implicit_trs)
            implicit_trs = []

    for child in table_el:
        ctag = _local_tag(child)
        if not ctag:
            continue
        if ctag == "caption" and not caption_text:
            caption_text = _cell_text_isolating_nested_tables(child)
        elif ctag == "thead":
            flush_implicit()
            trs = [tr for tr in child if _local_tag(tr) == "tr"]
            if trs:
                thead_groups.append(trs)
        elif ctag == "tbody":
            flush_implicit()
            trs = [tr for tr in child if _local_tag(tr) == "tr"]
            if trs:
                tbody_groups.append(trs)
        elif ctag == "tfoot":
            flush_implicit()
            trs = [tr for tr in child if _local_tag(tr) == "tr"]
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
                    text=_cell_text_isolating_nested_tables(cell_el),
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


def _is_hidden_element(el: Any, *, sanitize_ipi: bool) -> bool:
    if not sanitize_ipi or not hasattr(el, "get"):
        return False
    if el.get("hidden") is not None:
        return True
    if (el.get("aria-hidden") or "").strip().lower() == "true":
        cls = (el.get("class") or "").lower()
        if "katex" not in cls and "math" not in cls:
            return True
    cls_tokens = set(((el.get("class") or "").lower()).split())
    is_a11y_sr = bool(cls_tokens & {"sr-only", "visually-hidden", "screen-reader-text"})
    style = (el.get("style") or "").lower()
    if style and _HIDDEN_STYLE_RE.search(style):
        return True
    if style:
        compact = style.replace(" ", "")
        if ("overflow:hidden" in compact or "overflow:clip" in compact) and (
            "width:0" in compact or "height:0" in compact or "max-height:0" in compact or "max-width:0" in compact
        ):
            return True
        if not is_a11y_sr and ("clip:rect(0" in compact or "clip-path:inset(100%" in compact):
            return True
        if "position" in style and "-9999" in style:
            return True
        if "text-indent" in style and "-999" in style:
            return True
        if "color:transparent" in style.replace(" ", ""):
            return True
        m_fg = re.search(r"(?<![a-z-])color\s*:\s*(#[0-9a-f]{3,6}|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))", style)
        m_bg = re.search(r"background(?:-color)?\s*:\s*(#[0-9a-f]{3,6}|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))", style)
        if m_fg and m_bg and m_fg.group(1) == m_bg.group(1):
            return True
    return False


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
        xml_str = LET.tostring(el, encoding="unicode")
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

    def inline_text_and_features(node: Any) -> tuple[str, list[Formula]]:
        text_parts: list[str] = []
        raw_prose_parts: list[str] = []
        inline_formulas: list[Formula] = []

        def rec(n: Any) -> None:
            tag = _local_tag(n)
            if not tag:
                return
            if _is_hidden_element(n, sanitize_ipi=sanitize_ipi):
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
                    anchor = _nfc_clean("".join(n.itertext()))
                    if sanitize_ipi:
                        anchor = strip_adversarial_unicode_controls(anchor)
                    if href:
                        collected_links.append(LinkItem(href=href, anchor_text=anchor, rel=(n.get("rel") or "")))
            if tag == "br":
                text_parts.append("\n")
                raw_prose_parts.append("\n")
            if n.text:
                text_parts.append(n.text)
                raw_prose_parts.append(n.text)
            for ch in n:
                if _local_tag(ch) in ("table", "ul", "ol", "dl", "pre", "blockquote", "section", "article", "div"):
                    continue
                rec(ch)
                if ch.tail:
                    text_parts.append(ch.tail)
                    raw_prose_parts.append(ch.tail)

        rec(node)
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

    def _collect_nested_tables(outer_table: Any) -> None:
        def scan(node: Any) -> None:
            for ch in node:
                ctag = _local_tag(ch)
                if ctag == "table":
                    if include_tables:
                        ng = build_whatwg_table_grid(ch)
                        if ng.width > 0 and ng.height > 0:
                            blocks.append(ng.to_stage_table(current_hpath(), sanitize=sanitize_ipi))
                    _collect_nested_tables(ch)
                else:
                    scan(ch)
        scan(outer_table)

    def walk_block(el: Any) -> None:
        tag = _local_tag(el)
        if not tag:
            return
        if _is_hidden_element(el, sanitize_ipi=sanitize_ipi):
            return
        if tag in ("head", "style", "template", "noscript", "iframe", "object", "svg"):
            return
        if prune_boilerplate and tag in boilerplate_tags:
            return
        if prune_boilerplate and hasattr(el, "get"):
            role = (el.get("role") or "").strip().lower()
            if role in ("navigation", "banner", "contentinfo", "complementary"):
                if mode == "default" or role in ("navigation", "contentinfo"):
                    return

        if tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            txt, fms = inline_text_and_features(el)
            push_heading(int(tag[1]), txt)
            blocks.extend(fms)
            return

        if tag in ("script", "math"):
            fm = _extract_math_from_element(el)
            if fm is not None:
                blocks.append(Formula(fm.tex_or_mathml, fm.notation, fm.display, current_hpath()))
            return

        if tag == "table":
            role = (el.get("role") or "").strip().lower()
            if role == "presentation" and prune_boilerplate:
                for ch in el:
                    walk_block(ch)
                return
            if include_tables:
                grid = build_whatwg_table_grid(el)
                if grid.width > 0 and grid.height > 0:
                    blocks.append(grid.to_stage_table(current_hpath(), sanitize=sanitize_ipi))
            _collect_nested_tables(el)
            return

        if tag == "pre":
            lang = _infer_code_lang(el)
            raw_code = "".join(el.itertext())
            if sanitize_ipi:
                raw_code = strip_adversarial_unicode_controls(raw_code)
            if raw_code.strip():
                blocks.append(Code(lang=lang, text=raw_code, heading_path=current_hpath()))
            return

        if tag in ("p", "li", "dt", "dd", "summary", "figcaption"):
            txt, fms = inline_text_and_features(el)
            if txt:
                blocks.append(Paragraph(text=txt, heading_path=current_hpath()))
            blocks.extend(fms)
            for ch in el:
                if _local_tag(ch) in ("table", "ul", "ol", "dl", "pre", "blockquote", "div", "section"):
                    walk_block(ch)
            return

        block_child_tags = {
            "html", "body", "head", "form", "fieldset",
            "h1", "h2", "h3", "h4", "h5", "h6", "p", "ul", "ol", "li", "dl", "dt", "dd",
            "table", "pre", "blockquote", "section", "article", "main", "header", "footer",
            "nav", "aside", "details", "summary", "figure", "figcaption", "div", "math", "script",
        }
        has_struct_child = any(_local_tag(ch) in block_child_tags or "-" in _local_tag(ch) for ch in el)
        if not has_struct_child:
            txt, fms = inline_text_and_features(el)
            if txt:
                blocks.append(Paragraph(text=txt, heading_path=current_hpath()))
            blocks.extend(fms)
            return

        if el.text and el.text.strip():
            lead = _nfc_clean(strip_adversarial_unicode_controls(el.text) if sanitize_ipi else el.text)
            if lead:
                blocks.append(Paragraph(text=lead, heading_path=current_hpath()))
        for ch in el:
            walk_block(ch)
            if ch.tail and ch.tail.strip():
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
) -> AthenaStageIR:
    doc = parse_html5_document(html_str)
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


def adapt_trafilatura(
    html_str: str,
    *,
    doc_id: str = "",
    source_url: str = "",
    mode: ContenderMode = "default",
    include_tables: bool | None = None,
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
                href, _ = sanitize_url_credentials(href)
                if href:
                    links.append(LinkItem(href=href, anchor_text=_nfc_clean("".join(ref.itertext()))))
        return _nfc_clean(strip_adversarial_unicode_controls("".join(el.itertext())))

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
                blocks.append(Table(grid_2d=tuple(body), headers=tuple(hdrs), units={}, heading_path=cur_hp()))
        elif tag in ("code", "pre"):
            raw_c = strip_adversarial_unicode_controls("".join(node.itertext()))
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
    title = _nfc_clean(strip_adversarial_unicode_controls(doc.short_title() or ""))
    parsed = parse_html5_document(cleaned_html)
    ir = dom_to_stage_ir(
        parsed,
        doc_id=doc_id,
        source_url=source_url,
        contender_id=f"readability:{mode}",
        mode=mode,
        prune_boilerplate=False,
        include_tables=True,
        sanitize_ipi=True,
    )
    if title and not any(isinstance(b, Heading) and b.level == 1 for b in ir.blocks):
        h1 = Heading(level=1, path=(title,), text=title)
        return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=ir.contender_id, mode=mode, blocks=(h1, *ir.blocks))
    return ir


def adapt_justext(
    html_str: str,
    *,
    doc_id: str = "",
    source_url: str = "",
    mode: ContenderMode = "default",
    stoplist_lang: str = "English",
) -> AthenaStageIR:
    import justext

    if not (html_str or "").strip():
        return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=f"justext:{mode}", mode=mode, blocks=())
    _LANG_MAP = {
        "en": "English", "de": "German", "fr": "French", "es": "Spanish", "pt": "Portuguese",
        "it": "Italian", "nl": "Dutch", "ru": "Russian", "uk": "Ukrainian", "el": "Greek",
        "ar": "Arabic", "fa": "Persian", "he": "Hebrew", "hi": "Hindi", "mr": "Marathi",
        "bn": "Bengali", "ta": "Tamil", "te": "Telugu", "id": "Indonesian", "ms": "Malay",
        "tr": "Turkish", "pl": "Polish", "cs": "Czech", "ko": "Korean", "vi": "Vietnamese",
    }
    eff_lang = stoplist_lang
    m_lang = re.search(r'<html[^>]*\blang=["\']?([a-zA-Z]{2,3})', html_str[:2048], re.IGNORECASE)
    if m_lang:
        code = m_lang.group(1).lower()
        eff_lang = _LANG_MAP.get(code, "")
    try:
        stoplist = justext.get_stoplist(eff_lang) if eff_lang else frozenset()
    except Exception:
        stoplist = frozenset()

    paras = justext.justext(
        html_str,
        stoplist,
        length_low=(55 if mode == "default" else 25),
        length_high=(140 if mode == "default" else 100),
        stopwords_low=((0.16 if mode == "default" else 0.10) if stoplist else 0.0),
        stopwords_high=((0.24 if mode == "default" else 0.18) if stoplist else 0.0),
        max_link_density=(0.20 if mode == "default" else 0.45),
        no_headings=False,
    )
    blocks: list[StageBlock] = []
    heading_stack: list[tuple[int, str]] = []

    for p in paras:
        keep = (not p.is_boilerplate) if mode == "default" else (p.class_type in ("good", "neargood") or p.is_heading)
        if not keep:
            continue
        txt = _nfc_clean(strip_adversarial_unicode_controls(p.text))
        if not txt:
            continue
        if p.is_heading:
            m_h = re.search(r"\.h([1-6])(?:\.|$)", p.dom_path or "")
            lvl = int(m_h.group(1)) if m_h else 2
            while heading_stack and heading_stack[-1][0] >= lvl:
                heading_stack.pop()
            heading_stack.append((lvl, txt))
            blocks.append(Heading(level=lvl, path=tuple(t for _, t in heading_stack), text=txt))
        else:
            hp = tuple(t for _, t in heading_stack)
            blocks.append(Paragraph(text=txt, heading_path=hp))
            blocks.extend(_extract_inline_formulas_from_text(txt, hp))

    if mode == "favor_recall":
        parsed = parse_html5_document(html_str)
        aux = dom_to_stage_ir(
            parsed,
            doc_id=doc_id,
            source_url=source_url,
            contender_id=f"justext:{mode}",
            mode=mode,
            prune_boilerplate=True,
            include_tables=True,
            sanitize_ipi=True,
        )
        for b in aux.blocks:
            if isinstance(b, (Table, Code, Formula, Links)):
                blocks.append(b)

    return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=f"justext:{mode}", mode=mode, blocks=tuple(blocks))


def adapt_resiliparse(
    html_str: str,
    *,
    doc_id: str = "",
    source_url: str = "",
    mode: ContenderMode = "default",
) -> AthenaStageIR:
    from resiliparse.parse.html import HTMLTree

    if not (html_str or "").strip():
        return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=f"resiliparse:{mode}", mode=mode, blocks=())

    tree = HTMLTree.parse(html_str)
    body = tree.body or tree.document
    if body is None:
        return AthenaStageIR(doc_id=doc_id, source_url=source_url, contender_id=f"resiliparse:{mode}", mode=mode, blocks=())

    chrome_selectors = (
        "nav, footer, script, style, noscript, template, iframe"
        if mode == "favor_recall"
        else "nav, header, footer, aside, [role='navigation'], [role='banner'], [role='contentinfo'], .sidebar, .cookie-banner, .ad, .advertisement"
    )
    for bad in body.query_selector_all(chrome_selectors):
        if bad.parent is not None:
            bad.parent.remove_child(bad)

    parsed = parse_html5_document(body.html)
    return dom_to_stage_ir(
        parsed,
        doc_id=doc_id,
        source_url=source_url,
        contender_id=f"resiliparse:{mode}",
        mode=mode,
        prune_boilerplate=(mode == "default"),
        include_tables=True,
        sanitize_ipi=True,
    )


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
            blocks.append(Formula(tex_or_mathml=txt, notation="latex", heading_path=tuple(t for _, t in heading_stack)))
        elif "table" in rtype and isinstance(rec.get("grid_2d"), list):
            blocks.append(
                Table(
                    grid_2d=tuple(tuple(str(c) for c in r) for r in rec["grid_2d"]),
                    headers=tuple(tuple(str(c) for c in r) for r in rec.get("headers", [])),
                    units=dict(rec.get("units", {})),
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
    tokenize_fn = tokenizer or tokenize_fn or _default_bm25_tokenize
    if isinstance(query_tokens, str):
        q_terms = [t for t in tokenize_fn(query_tokens) if t]
    else:
        q_terms = [t for t in query_tokens if t]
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
            for tok in tokenize_fn(" ".join(blk.path)):
                weighted_tf[tok] = weighted_tf.get(tok, 0.0) + heading_weight
            dl = max(1.0, float(len(tokenize_fn(blk.text))))
        elif isinstance(blk, Paragraph):
            rendered = blk.text
            body_toks = tokenize_fn(blk.text)
            for tok in body_toks:
                weighted_tf[tok] = weighted_tf.get(tok, 0.0) + 1.0
            for tok in tokenize_fn(" ".join(blk.heading_path)):
                weighted_tf[tok] = weighted_tf.get(tok, 0.0) + (heading_weight * 0.35)
            dl = max(1.0, float(len(body_toks)))
        elif isinstance(blk, Table):
            hdr_str = " ".join(" ".join(r) for r in blk.headers)
            body_str = " ".join(" ".join(r) for r in blk.grid_2d)
            rendered = "\n".join(filter(None, [blk.caption, hdr_str, body_str]))
            body_toks = tokenize_fn(body_str)
            for tok in tokenize_fn(blk.caption + " " + hdr_str):
                weighted_tf[tok] = weighted_tf.get(tok, 0.0) + table_header_weight
            for tok in body_toks:
                weighted_tf[tok] = weighted_tf.get(tok, 0.0) + 1.0
            dl = max(1.0, float(len(body_toks) + len(tokenize_fn(hdr_str))))
        elif isinstance(blk, (Formula, Code)):
            rendered = blk.tex_or_mathml if isinstance(blk, Formula) else blk.text
            btoks = tokenize_fn(rendered)
            for tok in btoks:
                weighted_tf[tok] = weighted_tf.get(tok, 0.0) + 1.1
            for tok in tokenize_fn(" ".join(blk.heading_path)):
                weighted_tf[tok] = weighted_tf.get(tok, 0.0) + (heading_weight * 0.30)
            dl = max(1.0, float(len(btoks)))
        else:
            continue

        if not rendered.strip():
            continue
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
