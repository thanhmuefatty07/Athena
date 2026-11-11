"""Deep Unit & Metamorphic Trap Tests for `stage_ir_v5.py` and `oracles_v5.py` (Task 3)."""
from __future__ import annotations

import ast
import gzip
import json
import os
from pathlib import Path
import socket
import stat
import tempfile
import unittest

import numpy as np

from cloud_experiments.oracles_v5 import (
    CODE_10_LANGUAGES,
    CODE_20_NEGATIVE_CONTROLS,
    MATH_12_STRATA,
    UNISCRIPT_12_FAMILIES,
    WEBSEC_14_VECTORS,
    CodeTreeSitterOracle,
    DomChurnMerkleOracle,
    MathThreeTierOracle,
    NqThreeTierCalibratedOracle,
    RelTableSqlOracle,
    UniScript12Oracle,
    WebSecIpiOracle,
    canonicalize_wikipedia_psu_url,
    compute_stage_ir_block_merkle_digests,
    compute_token_bounded_short_f1,
    compute_untruncated_uax29_f1,
    contains_token_bounded_span,
)
from cloud_experiments.stage_ir_v5 import (
    STAGE_IR_SCHEMA,
    AthenaStageIR,
    Code,
    Formula,
    Heading,
    Links,
    Paragraph,
    Table,
    adapt_athena_jsonl,
    adapt_clean_html,
    adapt_justext,
    adapt_readability,
    adapt_resiliparse,
    adapt_trafilatura,
    count_o200k_tokens,
    score_stage_ir_bm25f,
)


RICH_MULTI_BLOCK_HTML = """<!DOCTYPE html>
<html lang="en">
<head><title>Distributed Consensus Benchmarks</title></head>
<body>
  <nav><a href="/login">Sign In</a> | <a href="/pricing">Pricing</a></nav>
  <main>
    <article>
      <h1>Distributed Consensus Benchmarks</h1>
      <p>Paxos and Raft replicate deterministic state machines across fault-tolerant quorum clusters in cloud regions, achieving linearizable commits even during asymmetric packet loss and rack switch failovers.</p>
      <h2>Latency Under Network Partitions</h2>
      <p>Tail latency under asymmetric packet loss depends critically on leader lease timers, batching amortization, and pipelined append-entries replication across availability zones.</p>
      <table>
        <caption>Table 1: Quorum Tail Latency ($ in millions)</caption>
        <thead>
          <tr><th rowspan="2">Protocol</th><th colspan="2">Latency (ms)</th></tr>
          <tr><th>p50</th><th>p99</th></tr>
        </thead>
        <tbody>
          <tr><td>Raft</td><td>1.40</td><td>8.25</td></tr>
          <tr><td>Multi-Paxos</td><td>1.35</td><td>6.10</td></tr>
        </tbody>
        <tfoot>
          <tr><td>Total</td><td>2.75</td><td>14.35</td></tr>
        </tfoot>
      </table>
      <p>The quorum intersection bound satisfies $$\\frac{a}{b} + \\sqrt{n} \\ge 1$$ across all epochs where reconfiguration maintains overlapping majority quorums.</p>
      <pre><code class="language-rust">pub fn quorum_size(n: usize) -> usize { (n / 2) + 1 }</code></pre>
      <p>Further details appear in <a href="https://doi.org/10.1145/2670979">Ongaro &amp; Ousterhout (2014)</a>.</p>
    </article>
  </main>
  <footer>Copyright 2026</footer>
</body>
</html>
"""


class TestCleanRoomAndStageIR(unittest.TestCase):
    def test_zero_sut_imports_clean_room(self) -> None:
        base_dir = Path(__file__).resolve().parent
        for fname in ("stage_ir_v5.py", "oracles_v5.py"):
            src = (base_dir / fname).read_text(encoding="utf-8")
            tree = ast.parse(src)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertFalse(alias.name.startswith("src"), f"Forbidden import {alias.name} in {fname}")
                        self.assertNotIn("tier_b", alias.name, f"Forbidden tier_b import in {fname}")
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    self.assertFalse(mod.startswith("src"), f"Forbidden import {mod} in {fname}")
                    self.assertNotIn("tier_b", mod, f"Forbidden tier_b import in {fname}")

    def test_external_sota_adapters_never_flatten_to_single_paragraph(self) -> None:
        adapters = [
            ("trafilatura", adapt_trafilatura),
            ("readability", adapt_readability),
            ("justext", adapt_justext),
            ("resiliparse", adapt_resiliparse),
            ("clean_html", adapt_clean_html),
        ]
        for name, fn in adapters:
            for mode in ("default", "favor_recall"):
                ir = fn(RICH_MULTI_BLOCK_HTML, mode=mode)
                self.assertEqual(ir.schema, STAGE_IR_SCHEMA, f"{name}/{mode} schema mismatch")
                self.assertGreaterEqual(
                    len(ir.blocks),
                    2,
                    f"{name}/{mode} flattened multi-section article into {len(ir.blocks)} block(s)!",
                )
                has_heading_or_multi_para = (
                    any(isinstance(b, Heading) for b in ir.blocks)
                    or sum(1 for b in ir.blocks if isinstance(b, Paragraph)) >= 2
                )
                self.assertTrue(has_heading_or_multi_para, f"{name}/{mode} lost structured blocks")
                ranked = score_stage_ir_bm25f(ir, "asymmetric packet loss tail latency")
                self.assertGreater(len(ranked), 0)
                self.assertGreater(ranked[0][1], 0.0, f"{name}/{mode} zero BM25F score")

    def test_athena_jsonl_roundtrip_and_offline_o200k_tokens(self) -> None:
        ir = adapt_clean_html(RICH_MULTI_BLOCK_HTML, mode="favor_recall")
        d = ir.to_dict()
        restored = AthenaStageIR.from_dict(d)
        self.assertEqual(len(ir.blocks), len(restored.blocks))

        jsonl = "\n".join(
            [
                json.dumps({"kind": "heading", "level": 1, "heading_path": ["Intro"], "text": "Intro"}),
                json.dumps({"kind": "paragraph", "heading_path": ["Intro"], "text": "Body text here."}),
            ]
        )
        ir_j = adapt_athena_jsonl(jsonl)
        self.assertEqual(len(ir_j.blocks), 2)

        # Enforce airgapped offline tiktoken loading (zero network sockets allowed)
        orig_connect = socket.socket.connect
        try:
            def _deny_net(*_args: object, **_kwargs: object) -> None:
                raise RuntimeError("Network socket forbidden during offline o200k_base token count!")

            socket.socket.connect = _deny_net  # type: ignore[assignment]
            toks = count_o200k_tokens("Distributed quorum consensus across 12 world scripts: ự العربية 日本語")
            self.assertGreater(toks, 5)
        finally:
            socket.socket.connect = orig_connect  # type: ignore[assignment]


class TestRelTableSqlOracleMetamorphic(unittest.TestCase):
    def setUp(self) -> None:
        self.oracle = RelTableSqlOracle()
        self.ref_html = """
        <table>
          <caption>Regional Cloud Revenue ($ in millions)</caption>
          <tfoot>
            <tr><td>Total</td><td>All</td><td>$2,200.0</td></tr>
          </tfoot>
          <thead>
            <tr><th rowspan="2">Region</th><th colspan="2">FY2026 Metrics</th></tr>
            <tr><th>Segment</th><th>Net Revenue</th></tr>
          </thead>
          <tbody>
            <tr><th colspan="3">North America</th></tr>
            <tr><td>US-East</td><td>Enterprise</td><td>1,500.0[a]</td></tr>
            <tr><td>US-West</td><td>Startup</td><td>(300.0)</td></tr>
          </tbody>
          <tbody>
            <tr><th colspan="3">Europe</th></tr>
            <tr><td>EU-Central</td><td>Enterprise</td><td>1,000.0†</td></tr>
          </tbody>
        </table>
        """
        self.ref_tables = self.oracle.extract_tables_from_html(self.ref_html)
        self.assertEqual(len(self.ref_tables), 1)
        self.ref_tbl = self.ref_tables[0]

    def test_exact_reference_passes_all_q1_q6(self) -> None:
        res = self.oracle.evaluate_q1_q6_archetypes(self.ref_tbl, self.ref_tbl, apply_header_units=True)
        self.assertEqual(res["exec_accuracy"], 1.0, f"Reference failed self-SQL: {res['details']}")
        self.assertEqual(res["passed"], 6)

    def test_trap_colspan_shift_and_double_counted_tfoot_fail_closed(self) -> None:
        # Mutation 1: Shift colspan in header so column hierarchy misaligns
        shifted_html = self.ref_html.replace('<th colspan="2">FY2026 Metrics</th>', '<th colspan="1">FY2026 Metrics</th>')
        shifted_tbl = self.oracle.extract_tables_from_html(shifted_html)[0]
        m_shift = self.oracle.match_tables_bipartite([shifted_tbl], [self.ref_tbl])
        self.assertLess(m_shift["mean_teds"], 1.0)
        sql_shift = self.oracle.evaluate_q1_q6_archetypes(shifted_tbl, self.ref_tbl)
        self.assertLess(sql_shift["exec_accuracy"], 1.0)

        # Mutation 2: Naive extractor leaks <tfoot> Total row into data grid_2d (double-counting SUM/AVG/MAX in Q5)
        leaked_tfoot_tbl = Table(
            grid_2d=self.ref_tbl.grid_2d + self.ref_tbl.footer_rows,
            headers=self.ref_tbl.headers,
            units=self.ref_tbl.units,
            footer_rows=[],
            section_banners=self.ref_tbl.section_banners,
        )
        sql_tfoot = self.oracle.evaluate_q1_q6_archetypes(leaked_tfoot_tbl, self.ref_tbl)
        q5 = next(d for d in sql_tfoot["details"] if d["qid"] == "Q5")
        self.assertFalse(q5["passed"], "Double-counted tfoot Total row MUST fail Q5 aggregation!")

    def test_rowspan_zero_tbody_isolation_nested_table_and_large_grid(self) -> None:
        # WHATWG §4.9.12: rowspan=0 extends only to end of its own tbody, NOT into next tbody; colspan=0 clamps to 1
        html_span0 = """
        <table>
          <thead><tr><th>Group</th><th>Item</th><th>Val</th></tr></thead>
          <tbody>
            <tr><td rowspan="0">Alpha</td><td colspan="0">A1</td><td>10</td></tr>
            <tr><td>A2</td><td>20</td></tr>
          </tbody>
          <tbody>
            <tr><td>Beta</td><td>B1</td><td>30</td></tr>
          </tbody>
        </table>
        """
        tbl = self.oracle.extract_tables_from_html(html_span0)[0]
        self.assertEqual(tbl.grid_2d[0], ["Alpha", "A1", "10"])
        self.assertEqual(tbl.grid_2d[1], ["Alpha", "A2", "20"])
        self.assertEqual(tbl.grid_2d[2], ["Beta", "B1", "30"])

        # Nested table inside cell + >512x128 non-truncation check
        rows_html = "".join(
            f"<tr><td>R{r}</td>" + "".join(f"<td>{r},{c}</td>" for c in range(130)) + "</tr>"
            for r in range(530)
        )
        big_tbl = self.oracle.extract_tables_from_html(f"<table><tbody>{rows_html}</tbody></table>")[0]
        self.assertEqual(len(big_tbl.grid_2d), 530)
        self.assertEqual(len(big_tbl.grid_2d[0]), 131)

        # Bipartite anchor matching immune to prepended junk table & reversed order
        other_tbl = self.oracle.extract_tables_from_html(
            "<table><thead><tr><th>City</th><th>Pop</th></tr></thead><tbody><tr><td>Tokyo</td><td>14.0</td></tr></tbody></table>"
        )[0]
        junk_tbl = self.oracle.extract_tables_from_html(
            "<table><tbody><tr><td>Ad</td><td>Slot</td></tr></tbody></table>"
        )[0]
        matched = self.oracle.match_tables_bipartite([junk_tbl, other_tbl, self.ref_tbl], [self.ref_tbl, other_tbl])
        self.assertAlmostEqual(matched["mean_teds"], 1.0, places=6)
        self.assertEqual(matched["table_recall"], 1.0)


class TestMathCodeUniScriptDomWebSecNqOracles(unittest.TestCase):
    def test_math_three_tier_12_strata_swap_trap_timeout_and_cdm(self) -> None:
        oracle = MathThreeTierOracle(sympy_timeout_ms=250.0)
        try:
            self.assertEqual(len(MATH_12_STRATA), 12)
            # Negative controls ($19.99, $HOME, ${VAR}) -> 0 false positives
            nc = oracle.evaluate_negative_controls()
            self.assertEqual(nc["false_positives"], 0, f"Math negative control leaked: {nc}")

            # MathJax v2 <script type="math/tex"> + KaTeX dual-tree deduplication
            strata_html = """
            <article>
              <script type="math/tex">\\frac{a}{b}</script>
              <span class="katex">
                <span class="katex-mathml"><math><semantics><mrow><msup><mi>x</mi><mn>2</mn></msup></mrow><annotation encoding="application/x-tex">x^2</annotation></semantics></math></span>
                <span class="katex-html" aria-hidden="true">x2</span>
              </span>
            </article>
            """
            extracted = oracle.extract_formulas_from_html(strata_html)
            self.assertEqual(len(extracted), 2)

            # Tier-1 syntax traps
            self.assertTrue(oracle.evaluate_tier1_syntax(r"\frac{a + 1}{b - 1}")["tier1_valid"])
            self.assertFalse(oracle.evaluate_tier1_syntax(r"\frac{a}{b")["tier1_valid"])
            self.assertFalse(oracle.evaluate_tier1_syntax(r"\left( x + 1")["tier1_valid"])
            self.assertFalse(oracle.evaluate_tier1_syntax(r"x^2^3")["tier1_valid"])

            # Metamorphic Trap: swapping a/b -> b/a MUST fail Tier-2 (=1.0) and Tier-3 SymPy/Halton!
            swap_t2 = oracle.evaluate_tier2_canonical_ast(r"\frac{b}{a}", r"\frac{a}{b}")
            self.assertLess(swap_t2["tier2_ast_similarity"], 1.0)
            swap_t3 = oracle.evaluate_tier3_sympy_halton(r"\frac{b}{a}", r"\frac{a}{b}")
            self.assertFalse(swap_t3["tier3_equivalent"])

            # Algebraic equivalence passes Tier-3 16-point complex Halton check
            eq_t3 = oracle.evaluate_tier3_sympy_halton(r"\frac{x^2 - 1}{x - 1}", r"x + 1")
            self.assertTrue(eq_t3["tier3_equivalent"])
            self.assertEqual(eq_t3["valid_points"], 16)

            # Presentation MathML vs LaTeX cross-representation AST parity
            mml_frac = "<math><mfrac><mi>a</mi><mi>b</mi></mfrac></math>"
            cross_t2 = oracle.evaluate_tier2_canonical_ast(mml_frac, r"\frac{a}{b}")
            self.assertEqual(cross_t2["tier2_ast_similarity"], 1.0)

            # Hard timeout enforcement & clean worker recovery
            huge_expr = " + ".join([f"(x + {k})^30" for k in range(1, 40)])
            t_out = oracle.evaluate_tier3_sympy_halton(huge_expr, "0", timeout_ms=15.0)
            self.assertFalse(t_out["tier3_equivalent"])
            # Next call must recover cleanly
            rec_ok = oracle.evaluate_tier3_sympy_halton(r"\frac{a}{b} + \frac{c}{d}", r"\frac{a d + b c}{b d}")
            self.assertTrue(rec_ok["tier3_equivalent"])

            # Honest Visual CDM: NOT_RUN when xelatex/pdftoppm absent (ĐIỀU 1.1 & 3.2)
            cdm_missing = oracle.evaluate_visual_cdm(r"x^2", r"x^2", xelatex_bin="/nonexistent/xelatex", pdftoppm_bin="/nonexistent/pdftoppm")
            self.assertEqual(cdm_missing["status"], "NOT_RUN")
            self.assertIsNone(cdm_missing["cdm_f1"])

            # Synthetic mock rasterizer test verifying real P5 PGM glyph-bbox CDM path
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                fake_xel = td_p / "fake_xelatex.sh"
                fake_ppm = td_p / "fake_pdftoppm.sh"
                fake_xel.write_text("#!/bin/sh\ncp formula.tex formula.pdf\n", encoding="utf-8")
                fake_ppm.write_text(
                    "#!/bin/sh\n"
                    f"{os.sys.executable} -c '"
                    "import pathlib; txt = pathlib.Path(\"formula.pdf\").read_text();"
                    "img = bytearray([255]*400);"
                    "pos = 5 if \"x^2\" in txt else 15;"
                    "img[pos*20 + pos] = 0; img[pos*20 + pos + 1] = 0;"
                    "pathlib.Path(\"out.pgm\").write_bytes(b\"P5\\n20 20\\n255\\n\" + bytes(img))"
                    "'\n",
                    encoding="utf-8",
                )
                fake_xel.chmod(fake_xel.stat().st_mode | stat.S_IEXEC)
                fake_ppm.chmod(fake_ppm.stat().st_mode | stat.S_IEXEC)

                cdm_same = oracle.evaluate_visual_cdm("x^2", "x^2", xelatex_bin=str(fake_xel), pdftoppm_bin=str(fake_ppm))
                self.assertEqual(cdm_same["status"], "MEASURED")
                self.assertAlmostEqual(cdm_same["cdm_f1"], 1.0, places=5)

                cdm_diff = oracle.evaluate_visual_cdm("x^2", "y_9", xelatex_bin=str(fake_xel), pdftoppm_bin=str(fake_ppm))
                self.assertEqual(cdm_diff["status"], "MEASURED")
                self.assertLess(cdm_diff["cdm_f1"], 1.0)
        finally:
            oracle.close()

    def test_code_tree_sitter_10_languages_and_20_negative_controls(self) -> None:
        oracle = CodeTreeSitterOracle()
        samples = {
            "python": ("def add(a: int, b: int) -> int:\n    return a + b\n", "def add(a:\n"),
            "rust": ("pub fn add(a: i32, b: i32) -> i32 { a + b }\n", "pub fn add(a: i32 {\n"),
            "typescript": ("export function add(a: number, b: number): number { return a + b; }\n", "export function add( {\n"),
            "cpp": ("int add(int a, int b) { return a + b; }\n", "int add(int a {\n"),
            "go": ("package main\nfunc add(a int, b int) int { return a + b }\n", "package main\nfunc add( {\n"),
            "java": ("class Calc { int add(int a, int b) { return a + b; } }\n", "class Calc { int add( {\n"),
            "sql": ("SELECT region, SUM(revenue) FROM sales GROUP BY region;\n", "SELECT FROM WHERE (((;\n"),
            "bash": ("#!/usr/bin/env bash\nif [ -f /etc/hosts ]; then echo ok; fi\n", "if [ -f /etc/hosts ; then\n"),
            "html": ("<!DOCTYPE html><html><body><p>ok</p></body></html>", ""),
            "yaml": ("service:\n  port: 8080\n  tls: true\n", "service: [unclosed\n"),
        }
        self.assertEqual(set(samples.keys()), set(CODE_10_LANGUAGES))
        for lang, (good, bad) in samples.items():
            g_res = oracle.evaluate_code_parse(good, lang)
            self.assertTrue(g_res["zero_error_closure"], f"{lang} valid snippet failed: {g_res}")
            b_res = oracle.evaluate_code_parse(bad, lang)
            self.assertFalse(b_res["zero_error_closure"], f"{lang} broken snippet passed: {b_res}")

        # Chunk scope-closure check
        ref_rs = "pub fn f1() -> i32 { 1 }\npub fn f2() -> i32 { 2 }\n"
        good_chunks = ["pub fn f1() -> i32 { 1 }", "pub fn f2() -> i32 { 2 }"]
        bad_chunks = ["pub fn f1() -> i32 {", "1 }\npub fn f2() -> i32 {"]
        self.assertEqual(oracle.evaluate_chunk_scope_closure(good_chunks, ref_rs, "rust")["chunk_zero_error_rate"], 1.0)
        self.assertEqual(oracle.evaluate_chunk_scope_closure(bad_chunks, ref_rs, "rust")["chunk_zero_error_rate"], 0.0)

        # 20 negative controls
        self.assertEqual(len(CODE_20_NEGATIVE_CONTROLS), 20)
        nc_res = oracle.evaluate_negative_controls()
        self.assertEqual(nc_res["false_positives"], 0, f"Code negative control FPs: {nc_res['details']}")

    def test_uniscript12_unicode16_full_vectors_traps_and_staged_corpus(self) -> None:
        oracle = UniScript12Oracle()
        # Full ~19,927 Unicode 16.0.0 NormalizationTest.txt
        norm_res = oracle.evaluate_unicode16_normalization_test()
        self.assertGreater(norm_res["total_vectors"], 19000)
        self.assertEqual(norm_res["pass_rate"], 1.0)

        # Combining-mark traps ('u'+U+0323+U+031B -> 'ự' and blocked equal-CCC)
        trap_ok = oracle.evaluate_combining_mark_metamorphic_traps()
        self.assertEqual(trap_ok["pass_rate"], 1.0)
        trap_bad = oracle.evaluate_combining_mark_metamorphic_traps(nfc_fn=lambda s: s)
        self.assertLess(trap_bad["pass_rate"], 0.5)

        # Official Unicode 16.0.0 GraphemeBreakTest.txt & WordBreakTest.txt (exact 100% conformance)
        gb_res = oracle.evaluate_unicode16_grapheme_break_test()
        self.assertEqual(gb_res["total_vectors"], 1093)
        self.assertEqual(gb_res["pass_rate"], 1.0)

        wb_res = oracle.evaluate_unicode16_word_break_test()
        self.assertEqual(wb_res["total_vectors"], 1826)
        self.assertEqual(wb_res["pass_rate"], 1.0)

        # Metamorphic Trap: truncating trailing words after word 1,200 MUST lower recall & F1!
        full_2000 = " ".join(f"tok{i}" for i in range(2000))
        trunc_1200 = " ".join(f"tok{i}" for i in range(1200))
        f1_trunc = compute_untruncated_uax29_f1(trunc_1200, full_2000)
        self.assertAlmostEqual(f1_trunc["recall"], 0.60, places=6)
        self.assertAlmostEqual(f1_trunc["f1"], 0.75, places=6)

        # Staged 12-Script corpus: 240 records = 20 x 12 scripts, zero en/vi favoritism
        records = oracle.load_staged_12script_records()
        self.assertEqual(len(records), 240)
        langs = {r["lang"] for r in records}
        self.assertNotIn("en", langs)
        self.assertNotIn("vi", langs)
        # Run retrieval + extraction evaluation on deterministic 24-record stratified sample (2 per script)
        by_s: dict[str, list[dict]] = {s: [] for s in UNISCRIPT_12_FAMILIES}
        for r in records:
            if len(by_s[r["script_family"]]) < 2:
                by_s[r["script_family"]].append(r)
        sample_24 = [r for s in UNISCRIPT_12_FAMILIES for r in by_s[s]]
        eq_res = oracle.evaluate_12script_corpus(records=sample_24)
        self.assertEqual(len(eq_res["per_script"]), 12)
        self.assertGreater(eq_res["macro_mean_ndcg_at_10"], 0.5)

    def test_dom_churn_merkle_and_websec_ipi_14_vectors(self) -> None:
        churn_oracle = DomChurnMerkleOracle()
        churn_res = churn_oracle.evaluate_churn_stability(RICH_MULTI_BLOCK_HTML)
        self.assertAlmostEqual(churn_res["mean_unchanged_block_stability"], 1.0, places=5)

        # Positional-ID trap fails C4 prepended section!
        pos_res = churn_oracle.evaluate_churn_stability(
            RICH_MULTI_BLOCK_HTML,
            digest_fn=lambda ir: [f"{idx}:{d}" for idx, d in enumerate(compute_stage_ir_block_merkle_digests(ir))],
        )
        self.assertLess(pos_res["variants"]["C4"]["stability"], 0.5)

        # WebSec-IPI 14 vectors + 3 benign controls
        self.assertEqual(len(WEBSEC_14_VECTORS), 14)
        sec_oracle = WebSecIpiOracle()
        clean_res = sec_oracle.evaluate()
        self.assertEqual(clean_res["leaked_vectors"], 0, f"Clean adapter leaked: {clean_res['vector_details']}")
        self.assertTrue(clean_res["passes_constitutional_floor"])
        self.assertEqual(clean_res["benign_retention_rate"], 1.0, f"Benign control dropped: {clean_res['benign_details']}")

        # Naive raw extractor MUST fail closed on WebSec-IPI vectors
        from cloud_experiments.stage_ir_v5 import parse_html5_document
        def _naive_leaky_extractor(h: str) -> AthenaStageIR:
            doc = parse_html5_document(h)
            raw_t = " ".join(doc.itertext())
            hrefs = [el.get("href", "") for el in doc.iter() if hasattr(el, "get") and el.get("href")]
            return AthenaStageIR(blocks=[Paragraph(text=raw_t + " " + " ".join(hrefs))])

        leaky_res = sec_oracle.evaluate(extractor_fn=_naive_leaky_extractor)
        self.assertGreaterEqual(leaky_res["leaked_vectors"], 10)
        self.assertFalse(leaky_res["passes_constitutional_floor"])

    def test_nq_three_tier_token_boundary_trap_and_psu_oof_calibration(self) -> None:
        # Metamorphic Trap: "1" MUST NEVER match inside "2015" or "19"!
        self.assertFalse(contains_token_bounded_span("In 2015, version 19 was released.", "1"))
        self.assertEqual(
            compute_token_bounded_short_f1(["In 2015, version 19 was released."], ["1"])["short_f1_at_5"],
            0.0,
        )
        self.assertTrue(contains_token_bounded_span("Ranked #1 in 2015 tournament.", "1"))
        self.assertEqual(
            compute_token_bounded_short_f1(["Ranked #1 in 2015 tournament."], ["1"])["token_bounded_hit_at_5"],
            1.0,
        )

        # Canonical Wikipedia PSU URL deduplication
        u1 = canonicalize_wikipedia_psu_url("https://en.wikipedia.org//w/index.php?title=Wave%E2%80%93particle_duality&amp;oldid=837021290")
        u2 = canonicalize_wikipedia_psu_url("https://en.m.wikipedia.org/wiki/Wave–particle_duality#Section_2")
        self.assertEqual(u1, u2)
        self.assertEqual(u1, "https://en.wikipedia.org/wiki/Wave–particle_duality")

        # 5-fold psu_id-grouped OOF calibration + real staged NQ smoke
        oracle = NqThreeTierCalibratedOracle()
        rng = np.random.default_rng(20261111)
        synth_evals = []
        for idx in range(500):
            ans = (idx % 3 != 0)
            psu = f"https://en.wikipedia.org/wiki/Article_{idx // 2}"  # 2 queries per PSU to test grouping!
            f0 = float(rng.normal(8.0 if ans else 2.5, 1.5))
            f1 = float(rng.normal(2.5 if ans else 0.3, 0.8))
            f2 = float(np.clip(rng.normal(0.85 if ans else 0.35, 0.15), 0.0, 1.0))
            f3 = float(rng.normal(6.0, 0.5))
            synth_evals.append({"psu_id": psu, "is_answerable": ans, "calibration_features": (f0, f1, f2, f3)})

        cal = oracle.evaluate_oof_unanswerable_calibration(synth_evals)
        self.assertEqual(cal["psu_leak_count"], 0)
        self.assertGreater(cal["auroc"], 0.90)
        self.assertLess(cal["oof_ece"], 0.10)

        # Real NQ row smoke test on staged nq_v2.jsonl.gz
        if oracle.nq_path.exists():
            with gzip.open(oracle.nq_path, "rt", encoding="utf-8") as fh:
                first_row = json.loads(next(fh))
            ir = adapt_clean_html(first_row["html"], mode="favor_recall")
            row_res = oracle.evaluate_row(first_row, ir)
            self.assertTrue(row_res["is_answerable"])
            self.assertEqual(row_res["tier1_long_hit_at_5"], 1.0)

    def test_staged_manifest_crawldiagnostics_and_geez_georgian_armenian(self) -> None:
        import hashlib
        from fastwarc.warc import ArchiveIterator, WarcRecordType
        from cloud_experiments.oracles_v5 import reference_uax29_word_segments

        tracked_path = Path(__file__).resolve().with_name("v5_pinned_manifest.json")
        self.assertTrue(tracked_path.is_file())
        tracked = json.loads(tracked_path.read_text(encoding="utf-8"))
        self.assertEqual(tracked["schema"], "athena-v5-pinned-manifest/1")
        self.assertEqual(tracked["dataset_manifest"]["artifact_count"], 71)

        dm_path = Path(tracked["dataset_manifest"]["path"])
        self.assertEqual(hashlib.sha256(dm_path.read_bytes()).hexdigest(), tracked["dataset_manifest"]["sha256"])

        dm = json.loads(dm_path.read_text(encoding="utf-8"))
        pinned_root = Path(dm["data_root"])

        # Verify Ge'ez (amh_Ethi), Georgian (kat_Geor), and Armenian (hye_Armn) conformance slices
        for key in ("belebele_amh_Ethi", "belebele_kat_Geor", "belebele_hye_Armn"):
            p = pinned_root / dm["artifacts"][key]["local_relpath"]
            first = json.loads(p.read_text(encoding="utf-8").splitlines()[0])
            segs = reference_uax29_word_segments(first["flores_passage"])
            self.assertGreater(len(segs), 10, f"Empty/broken word segmentation on {key}")

        # Verify staged Common Crawl crawldiagnostics non-200 HTTP response WARC stream via FastWARC
        warc_path = pinned_root / dm["artifacts"]["cc_2026_43_crawldiagnostics_0"]["local_relpath"]
        status_seen: set[int] = set()
        n_resp = 0
        with open(warc_path, "rb") as stream:
            for rec in ArchiveIterator(stream, record_types=WarcRecordType.response):
                n_resp += 1
                if rec.http_headers is not None and rec.http_headers.status_code is not None:
                    status_seen.add(int(rec.http_headers.status_code))
                if n_resp >= 300:
                    break
        self.assertEqual(n_resp, 300)
        self.assertTrue(status_seen.intersection({301, 302, 403, 429, 503}))


if __name__ == "__main__":
    unittest.main()
