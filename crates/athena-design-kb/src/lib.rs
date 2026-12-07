#![forbid(unsafe_code)]
//! Embedded MIT design knowledge base, fast BM25 search, and deterministic
//! generators for W3C DTCG JSON (`tokens.json`), Tailwind v4 `@theme` CSS,
//! and architectural `DESIGN.md` briefs.

pub mod bm25;
mod csv_parser;
pub mod datasets;
pub mod error;
pub mod generators;
pub mod model;

use std::sync::OnceLock;

use bm25::Bm25Index;
pub use bm25::SearchHit;
pub use datasets::DesignDatasets;
pub use error::DesignKbError;
pub use generators::{
    DesignBundle, DesignSelection, generate_bundle_for, generate_design_md,
    generate_dtcg_tokens_json, generate_tailwind_v4_css,
};
pub use model::{
    ChartGuideline, ColorPalette, DatasetCategory, DatasetCounts, DesignStyle, DomainGuideline,
    FontPairing, GoogleFontEntry, IconEntry, LandingPattern, MotionPreset, ProductProfile,
    StackGuideline, UiReasoningRule, UxGuideline,
};

static GLOBAL_KB: OnceLock<DesignKb> = OnceLock::new();

/// In-memory indexed design knowledge base backed by embedded MIT CSV datasets.
#[derive(Debug, Clone)]
pub struct DesignKb {
    datasets: DesignDatasets,
    index: Bm25Index,
}

impl DesignKb {
    /// Returns the process-wide lazily initialized [`DesignKb`] singleton.
    ///
    /// # Panics
    ///
    /// Panics only if the compile-time embedded CSV datasets are malformed.
    #[must_use]
    pub fn global() -> &'static Self {
        GLOBAL_KB.get_or_init(|| {
            Self::load_embedded().expect("embedded MIT design CSV datasets must be valid")
        })
    }

    /// Parses all embedded CSV datasets and builds the BM25 search index.
    pub fn load_embedded() -> Result<Self, DesignKbError> {
        let datasets = DesignDatasets::load_embedded()?;
        let index = Bm25Index::build(&datasets);
        Ok(Self { datasets, index })
    }

    /// Returns a reference to all parsed design datasets.
    #[must_use]
    pub const fn datasets(&self) -> &DesignDatasets {
        &self.datasets
    }

    /// Returns exact row counts across every embedded CSV dataset.
    #[must_use]
    pub fn counts(&self) -> DatasetCounts {
        self.datasets.counts()
    }

    /// Searches across all embedded datasets using BM25 ranking.
    #[must_use]
    pub fn search(&self, query: &str, top_k: usize) -> Vec<SearchHit> {
        self.index.search_filtered(query, None, None, top_k)
    }

    /// Searches within a single [`DatasetCategory`] using BM25 ranking.
    #[must_use]
    pub fn search_category(
        &self,
        query: &str,
        category: DatasetCategory,
        top_k: usize,
    ) -> Vec<SearchHit> {
        let cats = [category];
        self.index.search_filtered(query, Some(&cats), None, top_k)
    }

    /// Searches within a slice of [`DatasetCategory`] filters using BM25 ranking.
    #[must_use]
    pub fn search_categories(
        &self,
        query: &str,
        categories: &[DatasetCategory],
        top_k: usize,
    ) -> Vec<SearchHit> {
        self.index
            .search_filtered(query, Some(categories), None, top_k)
    }

    /// Searches framework-specific stack guidelines (`data/stacks/<stack_name>.csv`).
    #[must_use]
    pub fn search_stack(&self, query: &str, stack_name: &str, top_k: usize) -> Vec<SearchHit> {
        let cats = [DatasetCategory::Stack];
        self.index
            .search_filtered(query, Some(&cats), Some(stack_name), top_k)
    }

    /// Resolves a cohesive [`DesignSelection`] (style, palette, typography, landing, reasoning, UX)
    /// for a natural-language product or UI query.
    #[must_use]
    pub fn resolve<'a>(&'a self, query: &str, project_name: &str) -> DesignSelection<'a> {
        let product_hit = self.search_category(query, DatasetCategory::Product, 1);
        let matched_product = product_hit
            .first()
            .and_then(|h| self.datasets.products.get(h.record_index));

        let style_hits = self.search_category(query, DatasetCategory::Style, 5);
        let style = style_hits
            .iter()
            .filter_map(|h| self.datasets.styles.get(h.record_index))
            .find(|s| s.status.eq_ignore_ascii_case("active"))
            .or_else(|| {
                style_hits
                    .first()
                    .and_then(|h| self.datasets.styles.get(h.record_index))
            })
            .or_else(|| {
                matched_product.and_then(|p| {
                    self.search_category(&p.primary_style, DatasetCategory::Style, 1)
                        .first()
                        .and_then(|h| self.datasets.styles.get(h.record_index))
                })
            })
            .unwrap_or(&self.datasets.styles[0]);

        let palette_hits = self.search_category(query, DatasetCategory::Palette, 1);
        let palette = palette_hits
            .first()
            .and_then(|h| self.datasets.palettes.get(h.record_index))
            .unwrap_or(&self.datasets.palettes[0]);

        let typo_hits = self.search_category(query, DatasetCategory::Typography, 1);
        let typography = typo_hits
            .first()
            .and_then(|h| self.datasets.typography.get(h.record_index))
            .unwrap_or(&self.datasets.typography[0]);

        let landing_hits = self.search_category(query, DatasetCategory::LandingPattern, 1);
        let landing = landing_hits
            .first()
            .and_then(|h| self.datasets.landing.get(h.record_index))
            .or_else(|| {
                matched_product.and_then(|p| {
                    self.search_category(&p.landing_pattern, DatasetCategory::LandingPattern, 1)
                        .first()
                        .and_then(|h| self.datasets.landing.get(h.record_index))
                })
            });

        let reasoning_hits = self.search_category(query, DatasetCategory::UiReasoning, 1);
        let reasoning = reasoning_hits
            .first()
            .and_then(|h| self.datasets.ui_reasoning.get(h.record_index));

        let ux_hits = self.search_category(query, DatasetCategory::UxGuideline, 5);
        let mut ux_guidelines: Vec<&'a UxGuideline> = ux_hits
            .iter()
            .filter_map(|h| self.datasets.ux_guidelines.get(h.record_index))
            .collect();
        if ux_guidelines.is_empty() {
            ux_guidelines.extend(self.datasets.ux_guidelines.iter().take(3));
        }

        DesignSelection {
            query: query.to_owned(),
            project_name: project_name.to_owned(),
            style,
            palette,
            typography,
            landing,
            reasoning,
            ux_guidelines,
        }
    }

    /// Performs BM25 lookup and generates the complete artifact bundle (`tokens.json`,
    /// Tailwind v4 `@theme` CSS, and `DESIGN.md`).
    pub fn generate_bundle(
        &self,
        query: &str,
        project_name: &str,
    ) -> Result<DesignBundle, DesignKbError> {
        let selection = self.resolve(query, project_name);
        generate_bundle_for(&selection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn embedded_datasets_meet_exact_audit_counts() {
        let kb = DesignKb::global();
        let c = kb.counts();

        assert!(c.styles >= 67, "expected >= 67 styles, got {}", c.styles);
        assert!(
            c.palettes >= 96,
            "expected >= 96 palettes, got {}",
            c.palettes
        );
        assert!(
            c.typography >= 57,
            "expected >= 57 font pairings, got {}",
            c.typography
        );
        assert_eq!(c.styles, 89);
        assert_eq!(c.active_styles, 51);
        assert_eq!(c.palettes, 194);
        assert_eq!(c.typography, 74);
        assert_eq!(c.charts, 25);
        assert_eq!(c.ux_guidelines, 141);
        assert_eq!(c.landing, 34);
        assert_eq!(c.products, 194);
        assert_eq!(c.icons, 105);
        assert_eq!(c.ui_reasoning, 194);
        assert_eq!(c.motion, 20);
        assert_eq!(c.app_interface, 32);
        assert_eq!(c.react_performance, 44);
        assert_eq!(c.google_fonts, 1934);
        assert_eq!(c.stack_files, 23);
        assert_eq!(c.stack_guidelines, 1346);
    }

    #[test]
    fn csv_parser_handles_rfc4180_quotes_crlf_and_multiline() {
        let raw = "\u{FEFF}id,title,notes\r\n1,\"Hello, \"\"World\"\"\",\"line1\nline2\"\r\n2,plain,ok\r\n";
        let table = csv_parser::parse_csv("test.csv", raw).expect("valid RFC-4180 CSV");
        assert_eq!(table.headers, vec!["id", "title", "notes"]);
        assert_eq!(table.rows.len(), 2);
        assert_eq!(table.rows[0][1], "Hello, \"World\"");
        assert_eq!(table.rows[0][2], "line1\nline2");
        assert_eq!(table.rows[1][2], "ok");
    }

    #[test]
    fn csv_parser_rejects_unterminated_quotes_and_column_mismatch() {
        let bad_quote = "a,b\n1,\"unterminated\n";
        assert!(matches!(
            csv_parser::parse_csv("bad.csv", bad_quote),
            Err(DesignKbError::CsvParse { .. })
        ));

        let bad_cols = "a,b\n1,2,3\n";
        assert!(matches!(
            csv_parser::parse_csv("bad_cols.csv", bad_cols),
            Err(DesignKbError::CsvParse { row: 2, .. })
        ));
    }

    #[test]
    fn csv_parser_reports_empty_and_post_quote_errors() {
        assert!(matches!(
            csv_parser::parse_csv("empty.csv", "\n"),
            Err(DesignKbError::CsvParse { .. })
        ));
        assert!(matches!(
            csv_parser::parse_csv("trailing.csv", "a,b\n\"x\"junk,2\n"),
            Err(DesignKbError::CsvParse { row: 2, .. })
        ));
    }

    #[test]
    fn bm25_search_and_category_filters_return_relevant_hits() {
        let kb = DesignKb::global();

        let styles = kb.search_category("swiss minimalism grid", DatasetCategory::Style, 5);
        assert!(!styles.is_empty());
        assert_eq!(styles[0].category, DatasetCategory::Style);
        assert!(
            styles.iter().any(|h| h.title.contains("Minimalism")),
            "expected Minimalism style in {styles:?}"
        );

        let palettes = kb.search_category("fintech banking", DatasetCategory::Palette, 5);
        assert!(!palettes.is_empty());
        assert!(
            palettes
                .iter()
                .all(|h| h.category == DatasetCategory::Palette)
        );

        let fonts = kb.search_category("editorial serif luxury", DatasetCategory::Typography, 5);
        assert!(!fonts.is_empty());
        assert!(
            fonts
                .iter()
                .all(|h| h.category == DatasetCategory::Typography)
        );

        let charts = kb.search_category("time series trend", DatasetCategory::Chart, 3);
        assert!(!charts.is_empty());
        assert!(charts.iter().all(|h| h.category == DatasetCategory::Chart));

        let stack_hits = kb.search_stack("bounce reduced motion", "html-tailwind", 5);
        assert!(!stack_hits.is_empty());
        assert!(
            stack_hits
                .iter()
                .all(|h| h.stack_name.as_deref() == Some("html-tailwind"))
        );

        let multi = kb.search_categories(
            "accessibility contrast",
            &[
                DatasetCategory::UxGuideline,
                DatasetCategory::LandingPattern,
            ],
            6,
        );
        assert!(!multi.is_empty());
        assert!(multi.iter().all(|h| matches!(
            h.category,
            DatasetCategory::UxGuideline | DatasetCategory::LandingPattern
        )));
    }

    #[test]
    fn all_dataset_categories_are_searchable_and_non_empty() {
        let kb = DesignKb::global();
        let ds = kb.datasets();
        assert_eq!(ds.styles.len(), 89);
        assert_eq!(ds.palettes.len(), 194);
        assert_eq!(ds.typography.len(), 74);

        let probes = [
            (DatasetCategory::Style, "glassmorphism"),
            (DatasetCategory::Palette, "saas"),
            (DatasetCategory::Typography, "inter"),
            (DatasetCategory::Chart, "bar"),
            (DatasetCategory::UxGuideline, "focus"),
            (DatasetCategory::LandingPattern, "hero"),
            (DatasetCategory::Product, "fintech"),
            (DatasetCategory::Icon, "search"),
            (DatasetCategory::UiReasoning, "saas"),
            (DatasetCategory::Motion, "hover"),
            (DatasetCategory::AppInterface, "accessibility"),
            (DatasetCategory::ReactPerformance, "await"),
            (DatasetCategory::GoogleFont, "inter"),
            (DatasetCategory::Stack, "tailwind"),
        ];
        for (cat, q) in probes {
            let hits = kb.search_category(q, cat, 3);
            assert!(
                !hits.is_empty(),
                "expected hits for category {cat:?} query {q}"
            );
            assert!(hits.iter().all(|h| h.category == cat));
            assert!(!cat.as_str().is_empty());
        }
    }

    #[test]
    fn style_specific_radii_and_shadows_are_preserved_in_dtcg_and_css() {
        let kb = DesignKb::global();
        let swiss = kb
            .datasets()
            .styles
            .iter()
            .find(|s| s.style_id == "minimalism-and-swiss-style")
            .expect("swiss style present");
        let sel = DesignSelection {
            query: "swiss minimalism".to_owned(),
            project_name: "SwissApp".to_owned(),
            style: swiss,
            palette: &kb.datasets().palettes[0],
            typography: &kb.datasets().typography[0],
            landing: Some(&kb.datasets().landing[0]),
            reasoning: Some(&kb.datasets().ui_reasoning[0]),
            ux_guidelines: vec![&kb.datasets().ux_guidelines[0]],
        };
        let bundle = generate_bundle_for(&sel).unwrap();
        let dtcg: serde_json::Value = serde_json::from_str(&bundle.tokens_json).unwrap();
        assert_eq!(dtcg["radius"]["md"]["$value"], "0px");
        assert_eq!(dtcg["shadow"]["md"]["$value"]["blur"], "0px");
        assert!(bundle.tailwind_css.contains("--radius-md: 0px;"));
        assert!(bundle.tailwind_css.contains("--shadow-md: none;"));
    }

    #[test]
    fn empty_or_zero_top_k_search_returns_empty() {
        let kb = DesignKb::global();
        assert!(kb.search("   ", 5).is_empty());
        assert!(kb.search("saas dashboard", 0).is_empty());
    }

    #[test]
    fn generators_emit_valid_dtcg_tailwind_and_design_md() {
        let kb = DesignKb::global();
        let bundle = kb
            .generate_bundle(
                "fintech analytics dashboard swiss minimalism",
                "Athena Console",
            )
            .expect("bundle generation succeeds");

        let dtcg: serde_json::Value =
            serde_json::from_str(&bundle.tokens_json).expect("valid DTCG JSON");
        assert_eq!(dtcg["$schema"], "https://tr.designtokens.org/format/");
        assert_eq!(dtcg["color"]["light"]["surface"]["$value"], "#F9F9F9");
        assert_eq!(dtcg["color"]["dark"]["surface"]["$value"], "#0A0A0A");
        assert_eq!(dtcg["color"]["brand"]["primary"]["$type"], "color");
        assert!(dtcg["color"]["brand"]["primary"]["$description"].is_string());
        assert_eq!(
            dtcg["typography"]["fontFamily"]["heading"]["$type"],
            "fontFamily"
        );
        assert_eq!(dtcg["typography"]["fontSize"]["base"]["$type"], "dimension");
        assert_eq!(dtcg["spacing"]["md"]["$type"], "dimension");
        assert_eq!(dtcg["radius"]["md"]["$type"], "dimension");
        assert_eq!(dtcg["shadow"]["md"]["$type"], "shadow");

        assert!(bundle.tailwind_css.contains("@import \"tailwindcss\";"));
        assert!(bundle.tailwind_css.contains("@theme {"));
        assert!(bundle.tailwind_css.contains("--color-primary:"));
        assert!(bundle.tailwind_css.contains("--font-heading:"));
        assert!(bundle.tailwind_css.contains("--radius-md:"));
        assert!(bundle.tailwind_css.contains("--surface: #F9F9F9;"));
        assert!(bundle.tailwind_css.contains("--surface: #0A0A0A;"));
        assert!(
            bundle
                .tailwind_css
                .contains("prefers-reduced-motion: reduce")
        );

        assert!(
            bundle
                .design_md
                .contains("# Athena Console — Architectural Design Brief")
        );
        assert!(bundle.design_md.contains("## 2. Typography Scale"));
        assert!(
            bundle
                .design_md
                .contains("## 3. Color Palette & Light/Dark Semantic Contract")
        );
        assert!(
            bundle
                .design_md
                .contains("## 4. Grid, Spacing & Elevation Tokens")
        );
        assert!(
            bundle
                .design_md
                .contains("## 5. Anti-Slop & Accessibility Guardrails")
        );
        assert!(
            bundle
                .design_md
                .contains("## 6. Interactive State Specifications")
        );
    }

    #[test]
    fn bundle_generation_is_strictly_deterministic() {
        let kb = DesignKb::global();
        let b1 = kb
            .generate_bundle("b2b saas cloud dashboard", "Athena")
            .unwrap();
        let b2 = kb
            .generate_bundle("b2b saas cloud dashboard", "Athena")
            .unwrap();
        assert_eq!(b1, b2);
    }

    proptest! {
        #[test]
        fn prop_rfc4180_csv_roundtrip_preserves_fields(
            rows in proptest::collection::vec(
                proptest::collection::vec("[a-zA-Z0-9 ,\"\n]{0,20}", 3..=3),
                1..8
            )
        ) {
            let mut csv = String::from("c1,c2,c3\n");
            for r in &rows {
                for (idx, cell) in r.iter().enumerate() {
                    if idx > 0 {
                        csv.push(',');
                    }
                    csv.push('"');
                    for ch in cell.chars() {
                        if ch == '"' {
                            csv.push_str("\"\"");
                        } else {
                            csv.push(ch);
                        }
                    }
                    csv.push('"');
                }
                csv.push('\n');
            }
            let table = csv_parser::parse_csv("prop.csv", &csv).unwrap();
            prop_assert_eq!(table.rows.len(), rows.len());
            for (parsed, expected) in table.rows.iter().zip(rows.iter()) {
                prop_assert_eq!(parsed, expected);
            }
        }

        #[test]
        fn prop_arbitrary_queries_always_produce_valid_dtcg_and_css(
            query in "[a-zA-Z0-9 _-]{0,64}",
            top_k in 0usize..12usize,
        ) {
            let kb = DesignKb::global();
            let hits = kb.search(&query, top_k);
            prop_assert!(hits.len() <= top_k);
            for w in hits.windows(2) {
                prop_assert!(w[0].score >= w[1].score);
            }

            let bundle = kb.generate_bundle(&query, "PropTestApp").unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&bundle.tokens_json).unwrap();
            prop_assert_eq!(&parsed["color"]["light"]["surface"]["$value"], "#F9F9F9");
            prop_assert_eq!(&parsed["color"]["dark"]["surface"]["$value"], "#0A0A0A");
            let has_theme = bundle.tailwind_css.contains("@theme {");
            prop_assert!(has_theme);
            prop_assert!(bundle.design_md.contains("# PropTestApp"));
        }
    }
}
