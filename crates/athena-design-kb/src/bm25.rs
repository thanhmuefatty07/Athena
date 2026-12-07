//! Fast in-memory BM25 inverted index over the embedded MIT design datasets.

use ahash::{AHashMap, AHashSet};
use serde::{Deserialize, Serialize};

use crate::datasets::DesignDatasets;
use crate::model::DatasetCategory;

const BM25_K1: f32 = 1.5;
const BM25_B: f32 = 0.75;

/// Metadata for an indexed record inside the BM25 corpus.
#[derive(Debug, Clone)]
pub(crate) struct IndexedDoc {
    pub(crate) category: DatasetCategory,
    pub(crate) record_index: usize,
    pub(crate) title: String,
    pub(crate) subtitle: String,
    pub(crate) stack_name: Option<String>,
    pub(crate) active: bool,
}

/// A ranked BM25 search hit returned by [`crate::DesignKb::search`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    /// Dataset category of the matched record.
    pub category: DatasetCategory,
    /// Index of the record inside its category slice in [`DesignDatasets`].
    pub record_index: usize,
    /// Primary display title of the matched record.
    pub title: String,
    /// Concise secondary summary or domain context.
    pub subtitle: String,
    /// Optional stack name when `category == DatasetCategory::Stack`.
    pub stack_name: Option<String>,
    /// BM25 relevance score.
    pub score: f32,
}

/// Inverted BM25 index built once at knowledge-base initialization.
#[derive(Debug, Clone)]
pub(crate) struct Bm25Index {
    docs: Vec<IndexedDoc>,
    doc_lens: Vec<u16>,
    avg_doc_len: f32,
    postings: AHashMap<String, Vec<(u32, u16)>>,
    idf: AHashMap<String, f32>,
}

impl Bm25Index {
    /// Indexes every record across all datasets in [`DesignDatasets`].
    pub(crate) fn build(datasets: &DesignDatasets) -> Self {
        let estimated_docs = datasets.counts().total_records;
        let mut docs = Vec::with_capacity(estimated_docs);
        let mut doc_lens = Vec::with_capacity(estimated_docs);
        let mut postings: AHashMap<String, Vec<(u32, u16)>> = AHashMap::with_capacity(8192);
        let mut total_tokens: usize = 0;

        let mut add_doc = |meta: IndexedDoc, text_fields: &[(&str, u16)]| {
            let doc_id = docs.len() as u32;
            docs.push(meta);

            let mut tf_map: AHashMap<String, u16> = AHashMap::with_capacity(32);
            let mut doc_len: u32 = 0;
            for &(field, weight) in text_fields {
                for tok in tokenize(field) {
                    doc_len = doc_len.saturating_add(u32::from(weight));
                    let entry = tf_map.entry(tok).or_insert(0);
                    *entry = entry.saturating_add(weight);
                }
            }
            let clamped_len = doc_len.min(u32::from(u16::MAX)) as u16;
            doc_lens.push(clamped_len);
            total_tokens = total_tokens.saturating_add(usize::from(clamped_len));

            for (term, tf) in tf_map {
                postings.entry(term).or_default().push((doc_id, tf));
            }
        };

        for (i, s) in datasets.styles.iter().enumerate() {
            add_doc(
                IndexedDoc {
                    category: DatasetCategory::Style,
                    record_index: i,
                    title: s.style_category.clone(),
                    subtitle: s.best_for.clone(),
                    stack_name: None,
                    active: !s.status.eq_ignore_ascii_case("deprecated"),
                },
                &[
                    (&s.style_category, 3),
                    (&s.style_id, 3),
                    (&s.aliases, 2),
                    (&s.keywords, 2),
                    (&s.best_for, 2),
                    (&s.style_type, 1),
                    (&s.era_origin, 1),
                    (&s.ai_prompt_keywords, 1),
                    (&s.css_technical_keywords, 1),
                ],
            );
        }

        for (i, p) in datasets.palettes.iter().enumerate() {
            add_doc(
                IndexedDoc {
                    category: DatasetCategory::Palette,
                    record_index: i,
                    title: p.product_type.clone(),
                    subtitle: p.notes.clone(),
                    stack_name: None,
                    active: true,
                },
                &[(&p.product_type, 3), (&p.notes, 2), (&p.primary, 1)],
            );
        }

        for (i, t) in datasets.typography.iter().enumerate() {
            add_doc(
                IndexedDoc {
                    category: DatasetCategory::Typography,
                    record_index: i,
                    title: t.name.clone(),
                    subtitle: format!("{} / {}", t.heading_font, t.body_font),
                    stack_name: None,
                    active: true,
                },
                &[
                    (&t.name, 3),
                    (&t.heading_font, 2),
                    (&t.body_font, 2),
                    (&t.category, 2),
                    (&t.mood_keywords, 2),
                    (&t.best_for, 2),
                    (&t.notes, 1),
                ],
            );
        }

        for (i, c) in datasets.charts.iter().enumerate() {
            add_doc(
                IndexedDoc {
                    category: DatasetCategory::Chart,
                    record_index: i,
                    title: c.best_chart_type.clone(),
                    subtitle: c.data_type.clone(),
                    stack_name: None,
                    active: true,
                },
                &[
                    (&c.data_type, 3),
                    (&c.best_chart_type, 3),
                    (&c.keywords, 2),
                    (&c.secondary_options, 1),
                    (&c.when_to_use, 1),
                ],
            );
        }

        for (i, u) in datasets.ux_guidelines.iter().enumerate() {
            add_doc(
                IndexedDoc {
                    category: DatasetCategory::UxGuideline,
                    record_index: i,
                    title: u.issue.clone(),
                    subtitle: format!("{} ({})", u.category, u.severity),
                    stack_name: None,
                    active: true,
                },
                &[
                    (&u.issue, 3),
                    (&u.category, 2),
                    (&u.platform, 1),
                    (&u.description, 2),
                    (&u.do_rule, 1),
                ],
            );
        }

        for (i, l) in datasets.landing.iter().enumerate() {
            add_doc(
                IndexedDoc {
                    category: DatasetCategory::LandingPattern,
                    record_index: i,
                    title: l.pattern_name.clone(),
                    subtitle: l.section_order.clone(),
                    stack_name: None,
                    active: true,
                },
                &[
                    (&l.pattern_name, 3),
                    (&l.pattern_id, 3),
                    (&l.aliases, 2),
                    (&l.keywords, 2),
                    (&l.section_order, 1),
                    (&l.conversion_optimization, 1),
                ],
            );
        }

        for (i, pr) in datasets.products.iter().enumerate() {
            add_doc(
                IndexedDoc {
                    category: DatasetCategory::Product,
                    record_index: i,
                    title: pr.product_type.clone(),
                    subtitle: pr.primary_style.clone(),
                    stack_name: None,
                    active: true,
                },
                &[
                    (&pr.product_type, 3),
                    (&pr.keywords, 2),
                    (&pr.primary_style, 2),
                    (&pr.landing_pattern, 1),
                    (&pr.key_considerations, 1),
                ],
            );
        }

        for (i, ic) in datasets.icons.iter().enumerate() {
            add_doc(
                IndexedDoc {
                    category: DatasetCategory::Icon,
                    record_index: i,
                    title: ic.icon_name.clone(),
                    subtitle: format!("{} ({})", ic.category, ic.library),
                    stack_name: None,
                    active: true,
                },
                &[
                    (&ic.icon_name, 3),
                    (&ic.category, 2),
                    (&ic.keywords, 2),
                    (&ic.best_for, 1),
                    (&ic.semantic_role, 1),
                ],
            );
        }

        for (i, r) in datasets.ui_reasoning.iter().enumerate() {
            add_doc(
                IndexedDoc {
                    category: DatasetCategory::UiReasoning,
                    record_index: i,
                    title: r.ui_category.clone(),
                    subtitle: r.recommended_pattern.clone(),
                    stack_name: None,
                    active: true,
                },
                &[
                    (&r.ui_category, 3),
                    (&r.recommended_pattern, 2),
                    (&r.style_priority, 2),
                    (&r.color_mood, 1),
                    (&r.typography_mood, 1),
                    (&r.anti_patterns, 1),
                ],
            );
        }

        for (i, m) in datasets.motion.iter().enumerate() {
            add_doc(
                IndexedDoc {
                    category: DatasetCategory::Motion,
                    record_index: i,
                    title: format!("{} ({})", m.category, m.intensity_tier),
                    subtitle: format!("{} / {}", m.duration, m.easing),
                    stack_name: None,
                    active: true,
                },
                &[
                    (&m.category, 3),
                    (&m.intensity_tier, 2),
                    (&m.keywords, 2),
                    (&m.trigger, 2),
                    (&m.performance_notes, 1),
                ],
            );
        }

        for (i, a) in datasets.app_interface.iter().enumerate() {
            add_doc(
                IndexedDoc {
                    category: DatasetCategory::AppInterface,
                    record_index: i,
                    title: a.issue.clone(),
                    subtitle: format!("{} ({})", a.category, a.platform),
                    stack_name: None,
                    active: true,
                },
                &[
                    (&a.issue, 3),
                    (&a.keywords, 2),
                    (&a.category, 2),
                    (&a.description, 1),
                ],
            );
        }

        for (i, rp) in datasets.react_performance.iter().enumerate() {
            add_doc(
                IndexedDoc {
                    category: DatasetCategory::ReactPerformance,
                    record_index: i,
                    title: rp.issue.clone(),
                    subtitle: format!("{} ({})", rp.category, rp.severity),
                    stack_name: None,
                    active: true,
                },
                &[
                    (&rp.issue, 3),
                    (&rp.keywords, 2),
                    (&rp.category, 2),
                    (&rp.description, 1),
                ],
            );
        }

        for (i, gf) in datasets.google_fonts.iter().enumerate() {
            add_doc(
                IndexedDoc {
                    category: DatasetCategory::GoogleFont,
                    record_index: i,
                    title: gf.family.clone(),
                    subtitle: gf.category.clone(),
                    stack_name: None,
                    active: true,
                },
                &[
                    (&gf.family, 3),
                    (&gf.category, 2),
                    (&gf.keywords, 2),
                    (&gf.classifications, 1),
                ],
            );
        }

        for (i, sg) in datasets.stack_guidelines.iter().enumerate() {
            add_doc(
                IndexedDoc {
                    category: DatasetCategory::Stack,
                    record_index: i,
                    title: sg.guideline.clone(),
                    subtitle: format!("{} / {}", sg.stack_name, sg.category),
                    stack_name: Some(sg.stack_name.clone()),
                    active: !sg.status.eq_ignore_ascii_case("deprecated"),
                },
                &[
                    (&sg.stack_name, 3),
                    (&sg.guideline, 3),
                    (&sg.category, 2),
                    (&sg.description, 2),
                    (&sg.do_rule, 1),
                ],
            );
        }

        let n_docs = docs.len() as f32;
        let avg_doc_len = if docs.is_empty() {
            1.0
        } else {
            (total_tokens as f32 / n_docs).max(1.0)
        };

        let mut idf = AHashMap::with_capacity(postings.len());
        for (term, list) in &postings {
            let df = list.len() as f32;
            let score = ((n_docs - df + 0.5) / (df + 0.5) + 1.0).ln();
            idf.insert(term.clone(), score.max(0.0));
        }

        Self {
            docs,
            doc_lens,
            avg_doc_len,
            postings,
            idf,
        }
    }

    /// Searches across all indexed records or an optional category / stack filter.
    pub(crate) fn search_filtered(
        &self,
        query: &str,
        categories: Option<&[DatasetCategory]>,
        stack_filter: Option<&str>,
        top_k: usize,
    ) -> Vec<SearchHit> {
        if top_k == 0 {
            return Vec::new();
        }
        let terms = unique_query_tokens(query);
        if terms.is_empty() {
            return Vec::new();
        }

        let mut scores: AHashMap<u32, f32> = AHashMap::with_capacity(128);
        for term in &terms {
            let Some(idf) = self.idf.get(term).copied() else {
                continue;
            };
            let Some(list) = self.postings.get(term) else {
                continue;
            };
            for &(doc_id, tf_raw) in list {
                let meta = &self.docs[doc_id as usize];
                if let Some(allowed) = categories
                    && !allowed.contains(&meta.category)
                {
                    continue;
                }
                if let Some(stack) = stack_filter
                    && meta.stack_name.as_deref() != Some(stack)
                {
                    continue;
                }

                let tf = f32::from(tf_raw);
                let dl = f32::from(self.doc_lens[doc_id as usize].max(1));
                let denom = tf + BM25_K1 * (1.0 - BM25_B + BM25_B * (dl / self.avg_doc_len));
                let term_score = idf * ((tf * (BM25_K1 + 1.0)) / denom);
                let boost = if meta.active { 1.0 } else { 0.65 };
                *scores.entry(doc_id).or_insert(0.0) += term_score * boost;
            }
        }

        let mut ranked: Vec<(u32, f32)> = scores.into_iter().collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked.truncate(top_k);

        ranked
            .into_iter()
            .map(|(doc_id, score)| {
                let meta = &self.docs[doc_id as usize];
                SearchHit {
                    category: meta.category,
                    record_index: meta.record_index,
                    title: meta.title.clone(),
                    subtitle: meta.subtitle.clone(),
                    stack_name: meta.stack_name.clone(),
                    score,
                }
            })
            .collect()
    }
}

fn unique_query_tokens(query: &str) -> Vec<String> {
    let mut seen = AHashSet::new();
    let mut out = Vec::new();
    for tok in tokenize(query) {
        if seen.insert(tok.clone()) {
            out.push(tok);
        }
    }
    out
}

pub(crate) fn tokenize(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
}
