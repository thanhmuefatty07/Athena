//! Stratified Philox4x32-10 sampling, Parquet shard emission (`athena-schema`),
//! and all 8 real dataset curators for Athena-CloudBench v6:
//! 1. `cc_warc_10k`
//! 2. `wcxb_clean`
//! 3. `nq_full`
//! 4. `wikimedia_full`
//! 5. `wmb_code_full`
//! 6. `uniscript12_full`
//! 7. `websec_ipi_1400`
//! 8. `dom_churn_500`

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

use athena_schema::{DocRecord, PlaneProvenance, TableKind, TelemetryWriter};
use flate2::read::MultiGzDecoder;
use memchr::memmem;
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value, json};

fn de_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

use crate::dedup::{
    DEFAULT_MINHASH_JACCARD_THRESHOLD, DEFAULT_SIMHASH_HAMMING_THRESHOLD, DedupFingerprint,
    MinHash128, PslResolver, compute_simhash64, deduplicate_exact_and_near, extract_text_shingles,
    partition_disjoint_splits,
};
use crate::warc::{WarcStreamReader, is_html_mime, parse_http_response, sniff_and_decode_html};
use crate::websec_gen::{
    canonical_29_canary_templates, canonical_benign_controls, embed_snippet_into_html,
    structured_dos_bounds_specs,
};
use crate::{
    BuildConfig, CANONICAL_12_SCRIPTS, CorpusError, DatasetManifestEntry, PhiloxRng,
    ShardManifestEntry, detect_script_family, hash_file_sha256_and_blake3,
};

/// Maximum raw HTML bytes per Arrow `RecordBatch` (32 MiB — well below 2 GiB Binary i32 limit).
const MAX_BATCH_RAW_BYTES: usize = 32 * 1024 * 1024;
const MAX_BATCH_ROWS: usize = 250;

/// Intermediate candidate document before final split assignment & `DocRecord` emission.
#[derive(Debug, Clone)]
pub struct CandidateDoc {
    pub doc_id: String,
    pub corpus: String,
    pub url: String,
    pub psu_etld1: String,
    pub script_family: String,
    pub declared_charset: String,
    pub detected_charset: String,
    pub raw_html_bytes: Vec<u8>,
    pub blake3_hex: String,
    pub simhash64: u64,
    pub minhash: MinHash128,
    pub minhash_band_sig: u64,
    pub gold_text: Option<String>,
    pub preferred_split: Option<String>,
    pub extra_meta: Map<String, Value>,
}

impl CandidateDoc {
    /// Construct a `CandidateDoc` from raw bytes, computing exact BLAKE3, SimHash64,
    /// MinHash128, charset sniffing, and script family without ever truncating raw bytes.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn from_raw_html(
        doc_id: String,
        corpus: &str,
        url: String,
        psu_etld1: String,
        raw_html_bytes: Vec<u8>,
        http_charset: Option<&str>,
        script_override: Option<&str>,
        gold_text: Option<String>,
        preferred_split: Option<String>,
        mut extra_meta: Map<String, Value>,
    ) -> Self {
        let cs = sniff_and_decode_html(&raw_html_bytes, http_charset);
        let script_family = script_override
            .map(str::to_owned)
            .unwrap_or_else(|| detect_script_family(&cs.decoded_utf8).to_owned());
        let blake3_hex = blake3::hash(&raw_html_bytes).to_hex().to_string();
        let shingles = extract_text_shingles(&cs.decoded_utf8);
        let simhash64 = compute_simhash64(&shingles);
        let minhash = MinHash128::compute(&shingles);
        let minhash_band_sig = minhash.band_sig_u64();

        extra_meta.insert(
            "charset_evidence".to_owned(),
            Value::String(cs.evidence_source.to_owned()),
        );
        extra_meta.insert(
            "charset_decode_errors".to_owned(),
            Value::Bool(cs.had_decode_errors),
        );
        extra_meta.insert(
            "simhash64_hex".to_owned(),
            Value::String(format!("{simhash64:016x}")),
        );
        extra_meta.insert("minhash128_hex".to_owned(), Value::String(minhash.to_hex()));

        Self {
            doc_id,
            corpus: corpus.to_owned(),
            url,
            psu_etld1,
            script_family,
            declared_charset: cs.declared_charset,
            detected_charset: cs.detected_charset,
            raw_html_bytes,
            blake3_hex,
            simhash64,
            minhash,
            minhash_band_sig,
            gold_text,
            preferred_split,
            extra_meta,
        }
    }

    fn fingerprint(&self) -> DedupFingerprint {
        DedupFingerprint {
            doc_id: self.doc_id.clone(),
            psu_etld1: self.psu_etld1.clone(),
            blake3_hex: self.blake3_hex.clone(),
            simhash64: self.simhash64,
            minhash: self.minhash.clone(),
            minhash_band_sig: self.minhash_band_sig,
            raw_byte_len: self.raw_html_bytes.len() as u64,
            preferred_split: self.preferred_split.clone(),
        }
    }

    fn into_doc_record(
        self,
        provenance: &PlaneProvenance,
        split: String,
    ) -> Result<DocRecord, CorpusError> {
        let raw_byte_len = self.raw_html_bytes.len() as u64;
        let metadata_json = serde_json::to_string(&Value::Object(self.extra_meta))?;
        let rec = DocRecord {
            provenance: provenance.clone(),
            doc_id: self.doc_id,
            corpus: self.corpus,
            split,
            url: self.url,
            psu_etld1: self.psu_etld1,
            script_family: self.script_family,
            declared_charset: self.declared_charset,
            detected_charset: self.detected_charset,
            blake3_hex: self.blake3_hex,
            minhash_band_sig: self.minhash_band_sig,
            raw_byte_len,
            truncated: false,
            raw_html_bytes: self.raw_html_bytes,
            gold_text: self.gold_text,
            metadata_json,
        };
        rec.validate()?;
        Ok(rec)
    }
}

/// Reusable base page retained in memory for `websec_ipi_1400` and `dom_churn_500`.
#[derive(Debug, Clone)]
struct BasePage {
    doc_id: String,
    url: String,
    psu_etld1: String,
    html: String,
    preferred_split: Option<String>,
    source_kind: &'static str,
}

/// Harvested code snippet candidate from Wikimedia or Common Crawl for `wmb_code_full`.
#[derive(Debug, Clone)]
struct CodeCandidate {
    lang: String,
    doc_id: String,
    url: String,
    psu_etld1: String,
    html_bytes: Vec<u8>,
    snippet: String,
    source_kind: &'static str,
}

/// Build all 8 curated datasets sequentially (with inner `rayon` parallelism), writing
/// sharded Parquet files as each dataset completes to keep memory footprint bounded.
pub fn build_all_8_datasets(
    config: &BuildConfig,
    provenance: &PlaneProvenance,
) -> Result<
    (
        BTreeMap<String, DatasetManifestEntry>,
        Vec<ShardManifestEntry>,
    ),
    CorpusError,
> {
    let psl_path = config
        .data_root
        .join("v5_pinned")
        .join("psl")
        .join("public_suffix_list.dat");
    let psl = if psl_path.is_file() {
        PslResolver::from_dat_file(&psl_path).unwrap_or_else(|_| PslResolver::new())
    } else {
        PslResolver::new()
    };

    let mut datasets: BTreeMap<String, DatasetManifestEntry> = BTreeMap::new();
    let mut all_shards: Vec<ShardManifestEntry> = Vec::new();

    // 1. Common Crawl WARC single-pass harvest -> `cc_warc_10k` + side harvests for UniScript12, WebSec, Code.
    let cc_harvest = curate_cc_warc_10k(config, provenance, &psl)?;
    datasets.insert(cc_harvest.entry.corpus.clone(), cc_harvest.entry);
    all_shards.extend(cc_harvest.shards);

    // 2. WCXB clean (exact+near dedup + strict eTLD+1-disjoint dev/confirm) -> `wcxb_clean` + base pages for `dom_churn_500`.
    let (wcxb_entry, wcxb_shards, churn_bases) = curate_wcxb_clean(config, provenance, &psl)?;
    datasets.insert(wcxb_entry.corpus.clone(), wcxb_entry);
    all_shards.extend(wcxb_shards);

    // 3. Natural Questions FULL (ALL 7,830 answerable + unanswerable) -> `nq_full`.
    let (nq_entry, nq_shards) = curate_nq_full(config, provenance, &psl)?;
    datasets.insert(nq_entry.corpus.clone(), nq_entry);
    all_shards.extend(nq_shards);

    // 4. Wikimedia FULL (ALL 2,814+ math & 173+ spanned tables) + single-pass harvest for `code_10lang` & WebSec Wiki bases.
    let wm_harvest = curate_wikimedia_full(config, provenance, &psl)?;
    datasets.insert(wm_harvest.entry.corpus.clone(), wm_harvest.entry);
    all_shards.extend(wm_harvest.shards);

    // 5. WebMainBench 545 + 500+ code_10lang + 200 D1 negative controls -> `wmb_code_full`.
    let mut combined_code = wm_harvest.code_candidates;
    combined_code.extend(cc_harvest.code_candidates);
    let (wmb_entry, wmb_shards) = curate_wmb_code_full(config, provenance, &psl, combined_code)?;
    datasets.insert(wmb_entry.corpus.clone(), wmb_entry);
    all_shards.extend(wmb_shards);

    // 6. UniScript-12 FULL (240 Wikipedia QA + untruncated multilingual CC pages -> 600-1,200 total).
    let (uni_entry, uni_shards) =
        curate_uniscript12_full(config, provenance, &psl, cc_harvest.multilingual_by_script)?;
    datasets.insert(uni_entry.corpus.clone(), uni_entry);
    all_shards.extend(uni_shards);

    // 7. WebSec IPI 1400+ (29 benign canary templates x 70+ real CC/Wiki pages + benign controls + DoS/bounds specs).
    let (ws_entry, ws_shards) = curate_websec_ipi_1400(
        config,
        provenance,
        cc_harvest.websec_cc_bases,
        wm_harvest.websec_wiki_bases,
    )?;
    datasets.insert(ws_entry.corpus.clone(), ws_entry);
    all_shards.extend(ws_shards);

    // 8. DOM Churn 500 (400 longitudinal C1..C4 mutation pairs from 100 distinct-eTLD+1 real pages).
    let (churn_entry, churn_shards) = curate_dom_churn_500(config, provenance, churn_bases)?;
    datasets.insert(churn_entry.corpus.clone(), churn_entry);
    all_shards.extend(churn_shards);

    Ok((datasets, all_shards))
}

/// Partition `candidates` strictly disjointly across `dev` and `confirm`, write Parquet shards
/// using `athena_schema::TelemetryWriter`, and compute exact manifest receipts.
pub fn finalize_and_write_dataset(
    corpus_name: &str,
    candidates: Vec<CandidateDoc>,
    config: &BuildConfig,
    provenance: &PlaneProvenance,
    extra_stats: Value,
    started: Instant,
) -> Result<(DatasetManifestEntry, Vec<ShardManifestEntry>), CorpusError> {
    let fingerprints: Vec<DedupFingerprint> =
        candidates.iter().map(CandidateDoc::fingerprint).collect();
    let (splits, audit) = partition_disjoint_splits(
        &fingerprints,
        corpus_name,
        config.seed,
        config.dev_fraction,
        DEFAULT_MINHASH_JACCARD_THRESHOLD,
    );
    if !audit.is_clean() {
        return Err(CorpusError::VerificationFailed {
            detail: format!("internal split partition leak in `{corpus_name}`: {audit:?}"),
        });
    }

    let mut distinct_psu: BTreeSet<String> = BTreeSet::new();
    let mut distinct_b3: BTreeSet<String> = BTreeSet::new();
    let mut charset_hist: BTreeMap<String, usize> = BTreeMap::new();
    let mut script_hist: BTreeMap<String, usize> = BTreeMap::new();
    let mut non_utf8_count = 0usize;
    let mut truncated_count = 0usize;
    let mut total_raw_html_bytes = 0u64;

    let mut records: Vec<DocRecord> = Vec::with_capacity(candidates.len());
    for (cand, split) in candidates.into_iter().zip(splits) {
        distinct_psu.insert(cand.psu_etld1.clone());
        distinct_b3.insert(cand.blake3_hex.clone());
        *charset_hist
            .entry(cand.detected_charset.clone())
            .or_insert(0) += 1;
        *script_hist.entry(cand.script_family.clone()).or_insert(0) += 1;
        if cand.detected_charset != "utf-8" {
            non_utf8_count += 1;
        }
        total_raw_html_bytes =
            total_raw_html_bytes.saturating_add(cand.raw_html_bytes.len() as u64);
        let rec = cand.into_doc_record(provenance, split)?;
        if rec.truncated {
            truncated_count += 1;
        }
        records.push(rec);
    }

    // Deterministic canonical ordering by (split, doc_id) before sharding.
    records.sort_by(|a, b| a.split.cmp(&b.split).then_with(|| a.doc_id.cmp(&b.doc_id)));

    let shards = write_sharded_doc_records(
        corpus_name,
        &records,
        &config.out_dir,
        config.max_rows_per_shard,
        config.max_raw_bytes_per_shard,
    )?;
    let total_parquet_bytes: u64 = shards.iter().map(|s| s.file_bytes).sum();

    let entry = DatasetManifestEntry {
        corpus: corpus_name.to_owned(),
        total_docs: records.len(),
        dev_docs: audit.dev_count,
        confirm_docs: audit.confirm_count,
        distinct_psu_etld1: distinct_psu.len(),
        distinct_blake3: distinct_b3.len(),
        dev_confirm_psu_overlap: audit.psu_overlap,
        dev_confirm_blake3_overlap: audit.blake3_overlap,
        dev_confirm_minhash_band_overlap: audit.minhash_band_overlap,
        dev_confirm_near_dup_overlap: audit.near_dup_overlap,
        truncated_count,
        non_utf8_count,
        total_raw_html_bytes,
        total_parquet_bytes,
        shard_count: shards.len(),
        charset_histogram: charset_hist,
        script_histogram: script_hist,
        extra_stats,
        elapsed_secs: started.elapsed().as_secs_f64(),
    };

    Ok((entry, shards))
}

/// Write `DocRecord`s into size- and row-bounded ZSTD Parquet shards via `TelemetryWriter`,
/// computing both exact SHA-256 and BLAKE3 digests for every shard.
pub fn write_sharded_doc_records(
    corpus_name: &str,
    records: &[DocRecord],
    out_dir: &Path,
    max_rows_per_shard: usize,
    max_raw_bytes_per_shard: usize,
) -> Result<Vec<ShardManifestEntry>, CorpusError> {
    let corpus_dir = out_dir.join(corpus_name);
    fs::create_dir_all(&corpus_dir)?;

    let mut shard_ranges: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    while start < records.len() {
        let mut end = start;
        let mut bytes_in_shard = 0usize;
        while end < records.len() && (end - start) < max_rows_per_shard {
            let rec_bytes = records[end].raw_html_bytes.len();
            if end > start && bytes_in_shard.saturating_add(rec_bytes) > max_raw_bytes_per_shard {
                break;
            }
            bytes_in_shard = bytes_in_shard.saturating_add(rec_bytes);
            end += 1;
        }
        shard_ranges.push((start, end));
        start = end;
    }

    let shards: Result<Vec<ShardManifestEntry>, CorpusError> = shard_ranges
        .par_iter()
        .enumerate()
        .map(|(shard_idx, &(s, e))| {
            let rel_path = format!("{corpus_name}/part-{shard_idx:05}.parquet");
            let full_path = out_dir.join(&rel_path);
            let slice = &records[s..e];

            let mut writer = TelemetryWriter::create(&full_path, TableKind::DocRecords)?;
            let mut b_start = 0usize;
            while b_start < slice.len() {
                let mut b_end = b_start;
                let mut b_bytes = 0usize;
                while b_end < slice.len() && (b_end - b_start) < MAX_BATCH_ROWS {
                    let rb = slice[b_end].raw_html_bytes.len();
                    if b_end > b_start && b_bytes.saturating_add(rb) > MAX_BATCH_RAW_BYTES {
                        break;
                    }
                    b_bytes = b_bytes.saturating_add(rb);
                    b_end += 1;
                }
                writer.append_rows(&slice[b_start..b_end])?;
                b_start = b_end;
            }

            let receipt = writer.finish()?;
            let (file_bytes, sha256_hex, blake3_hex) = hash_file_sha256_and_blake3(&full_path)?;
            debug_assert_eq!(blake3_hex, receipt.blake3_hex);

            let dev_count = slice.iter().filter(|r| r.split == "dev").count();
            let confirm_count = slice.len() - dev_count;
            let raw_html_bytes: u64 = slice.iter().map(|r| r.raw_byte_len).sum();

            Ok(ShardManifestEntry {
                relative_path: rel_path,
                corpus: corpus_name.to_owned(),
                row_count: slice.len(),
                dev_count,
                confirm_count,
                file_bytes,
                raw_html_bytes,
                sha256_hex,
                blake3_hex,
            })
        })
        .collect();

    shards
}

// ============================================================================
// 1. Common Crawl WARC (`cc_warc_10k`) + Multi-Dataset Single-Pass Harvest
// ============================================================================

struct CcHarvestOutput {
    entry: DatasetManifestEntry,
    shards: Vec<ShardManifestEntry>,
    multilingual_by_script: BTreeMap<String, Vec<CandidateDoc>>,
    websec_cc_bases: Vec<BasePage>,
    code_candidates: Vec<CodeCandidate>,
}

struct PerWarcHarvest {
    size_buckets: Vec<Vec<CandidateDoc>>,
    non_utf8_by_charset: BTreeMap<String, Vec<CandidateDoc>>,
    script_harvest: BTreeMap<String, Vec<CandidateDoc>>,
    websec_bases: Vec<BasePage>,
    code_candidates: Vec<CodeCandidate>,
    scanned_html_200: usize,
    skipped_warc_truncated: usize,
}

fn coarse_size_bucket(len: usize) -> usize {
    match len {
        0..8_192 => 0,
        8_192..16_384 => 1,
        16_384..32_768 => 2,
        32_768..65_536 => 3,
        65_536..131_072 => 4,
        131_072..262_144 => 5,
        262_144..524_288 => 6,
        524_288..1_048_576 => 7,
        1_048_576..4_194_304 => 8,
        _ => 9,
    }
}

fn reservoir_insert<T>(
    buf: &mut Vec<T>,
    seen_total: &mut usize,
    cap: usize,
    item: T,
    rng: &mut PhiloxRng,
) {
    *seen_total += 1;
    if buf.len() < cap {
        buf.push(item);
    } else {
        let j = rng.gen_range(*seen_total);
        if j < cap {
            buf[j] = item;
        }
    }
}

fn collect_files_recursive(dir: &Path, predicate: &dyn Fn(&Path) -> bool, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
    paths.sort();
    for p in paths {
        if p.is_dir() {
            collect_files_recursive(&p, predicate, out);
        } else if predicate(&p) {
            out.push(p);
        }
    }
}

fn curate_cc_warc_10k(
    config: &BuildConfig,
    provenance: &PlaneProvenance,
    psl: &PslResolver,
) -> Result<CcHarvestOutput, CorpusError> {
    let started = Instant::now();
    let cc_root = config.data_root.join("cc");
    let mut warc_files = Vec::new();
    collect_files_recursive(
        &cc_root,
        &|p: &Path| {
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            name.ends_with(".warc.gz") || name.ends_with(".warc.zst") || name.ends_with(".warc")
        },
        &mut warc_files,
    );
    warc_files.sort();
    if warc_files.is_empty() {
        return Err(CorpusError::MissingSource {
            path: cc_root,
            detail: "no .warc / .warc.gz / .warc.zst files found".to_owned(),
        });
    }

    let per_warc_results: Result<Vec<PerWarcHarvest>, CorpusError> = warc_files
        .par_iter()
        .enumerate()
        .map(|(warc_idx, warc_path)| {
            scan_single_warc(
                warc_idx,
                warc_path,
                config.seed,
                config.cc_max_scan_per_warc,
                psl,
            )
        })
        .collect();
    let per_warc_results = per_warc_results?;

    let mut total_scanned_html_200 = 0usize;
    let mut total_skipped_truncated = 0usize;
    let mut all_cc_pool: Vec<CandidateDoc> = Vec::new();
    let mut multilingual_by_script: BTreeMap<String, Vec<CandidateDoc>> = BTreeMap::new();
    let mut websec_cc_bases: Vec<BasePage> = Vec::new();
    let mut code_candidates: Vec<CodeCandidate> = Vec::new();
    let mut seen_websec_psu: HashSet<String> = HashSet::new();

    for res in per_warc_results {
        total_scanned_html_200 += res.scanned_html_200;
        total_skipped_truncated += res.skipped_warc_truncated;
        for bucket in res.size_buckets {
            all_cc_pool.extend(bucket);
        }
        for (_, docs) in res.non_utf8_by_charset {
            all_cc_pool.extend(docs);
        }
        for (sf, docs) in res.script_harvest {
            multilingual_by_script.entry(sf).or_default().extend(docs);
        }
        for bp in res.websec_bases {
            if seen_websec_psu.insert(bp.psu_etld1.clone()) {
                websec_cc_bases.push(bp);
            }
        }
        code_candidates.extend(res.code_candidates);
    }

    // Include real pinned Common Crawl poison-pill stress pages if present.
    let mut poison_pill_ids: HashSet<String> = HashSet::new();
    let poison_dir = config.data_root.join("v5_pinned").join("poison_pills");
    let poison_specs = [
        (
            "eddy_county_new_mexico_response_544318512.html",
            "cc_poison_eddy_county_544318512",
            "https://wellwiki.org/wiki/Eddy_County,_New_Mexico",
        ),
        (
            "minimized_non_main_linked_table_4096rows.html",
            "cc_poison_nav_table_4096rows",
            "https://navtable-poison-4096.wellwiki.org/wiki/Minimized_4096rows",
        ),
    ];
    for (fname, did, url) in poison_specs {
        let p = poison_dir.join(fname);
        if p.is_file() {
            let raw = fs::read(&p)?;
            let mut meta = Map::new();
            meta.insert("is_poison_pill".to_owned(), Value::Bool(true));
            meta.insert("source_file".to_owned(), Value::String(fname.to_owned()));
            let cand = CandidateDoc::from_raw_html(
                did.to_owned(),
                "cc_warc_10k",
                url.to_owned(),
                psl.etld_plus_one(url),
                raw,
                Some("utf-8"),
                None,
                None,
                None,
                meta,
            );
            poison_pill_ids.insert(cand.doc_id.clone());
            all_cc_pool.push(cand);
        }
    }

    // Deduplicate exact BLAKE3 + near-duplicate MinHash128/SimHash64 across all CC candidates.
    let fps: Vec<DedupFingerprint> = all_cc_pool.iter().map(CandidateDoc::fingerprint).collect();
    let dedup_rep = deduplicate_exact_and_near(
        &fps,
        DEFAULT_MINHASH_JACCARD_THRESHOLD,
        DEFAULT_SIMHASH_HAMMING_THRESHOLD,
    );
    let mut deduped: Vec<CandidateDoc> = dedup_rep
        .kept_indices
        .into_iter()
        .map(|i| all_cc_pool[i].clone())
        .collect();
    deduped.sort_by(|a, b| a.doc_id.cmp(&b.doc_id));

    // Compute empirical 10-decile size cutoffs over the deduplicated pool.
    let mut sorted_lens: Vec<usize> = deduped.iter().map(|d| d.raw_html_bytes.len()).collect();
    sorted_lens.sort_unstable();
    let mut decile_edges = [0usize; 9];
    if !sorted_lens.is_empty() {
        for (d, edge) in decile_edges.iter_mut().enumerate() {
            let pos = ((d + 1) * sorted_lens.len() / 10).min(sorted_lens.len() - 1);
            *edge = sorted_lens[pos];
        }
    }

    let assign_decile = |len: usize| -> usize {
        for (d, &edge) in decile_edges.iter().enumerate() {
            if len <= edge {
                return d;
            }
        }
        9
    };

    // Stratified deterministic selection targeting `config.cc_target_count` (10,000).
    let target = config.cc_target_count.min(deduped.len());
    let mut selected_flags = vec![false; deduped.len()];
    let mut selected_indices: Vec<usize> = Vec::with_capacity(target);
    let mut rng = PhiloxRng::new(config.seed, 0xCC10_0001);

    // Priority 1: Real poison-pill stress pages.
    for (i, doc) in deduped.iter().enumerate() {
        if poison_pill_ids.contains(&doc.doc_id) && selected_indices.len() < target {
            selected_flags[i] = true;
            selected_indices.push(i);
        }
    }

    // Priority 2: Guaranteed multi-charset coverage across EVERY non-UTF-8 detected charset.
    let mut by_non_utf8_cs: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, doc) in deduped.iter().enumerate() {
        if !selected_flags[i] && doc.detected_charset != "utf-8" {
            by_non_utf8_cs
                .entry(doc.detected_charset.clone())
                .or_default()
                .push(i);
        }
    }
    let per_charset_quota = (target / 150).clamp(15, 60);
    for (_, mut idxs) in by_non_utf8_cs {
        rng.shuffle(&mut idxs);
        for i in idxs.into_iter().take(per_charset_quota) {
            if selected_indices.len() >= target {
                break;
            }
            if !selected_flags[i] {
                selected_flags[i] = true;
                selected_indices.push(i);
            }
        }
    }

    // Priority 3: Large stress pages (>= 1 MiB) up to 2% of target (200 docs at 10k).
    let mut stress_idxs: Vec<usize> = deduped
        .iter()
        .enumerate()
        .filter(|(i, d)| !selected_flags[*i] && d.raw_html_bytes.len() >= 1_048_576)
        .map(|(i, _)| i)
        .collect();
    rng.shuffle(&mut stress_idxs);
    for i in stress_idxs.into_iter().take((target / 50).max(10)) {
        if selected_indices.len() >= target {
            break;
        }
        selected_flags[i] = true;
        selected_indices.push(i);
    }

    // Priority 4: Balanced fill across all 10 empirical size deciles D0..D9.
    let mut decile_pools: [Vec<usize>; 10] = std::array::from_fn(|_| Vec::new());
    let mut decile_counts = [0usize; 10];
    for &i in &selected_indices {
        decile_counts[assign_decile(deduped[i].raw_html_bytes.len())] += 1;
    }
    for (i, doc) in deduped.iter().enumerate() {
        if !selected_flags[i] {
            decile_pools[assign_decile(doc.raw_html_bytes.len())].push(i);
        }
    }
    for pool in &mut decile_pools {
        rng.shuffle(pool);
    }

    let decile_target = target.div_ceil(10);
    // Round-robin fill each decile up to `decile_target`.
    for d in 0..10 {
        while decile_counts[d] < decile_target && selected_indices.len() < target {
            let Some(i) = decile_pools[d].pop() else {
                break;
            };
            if !selected_flags[i] {
                selected_flags[i] = true;
                selected_indices.push(i);
                decile_counts[d] += 1;
            }
        }
    }
    // Top up any remaining slots round-robin across non-empty deciles.
    while selected_indices.len() < target {
        let mut progressed = false;
        for d in 0..10 {
            if selected_indices.len() >= target {
                break;
            }
            if let Some(i) = decile_pools[d].pop()
                && !selected_flags[i]
            {
                selected_flags[i] = true;
                selected_indices.push(i);
                decile_counts[d] += 1;
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }

    let mut decile_hist: BTreeMap<String, usize> = BTreeMap::new();
    let mut selected_docs: Vec<CandidateDoc> = Vec::with_capacity(selected_indices.len());
    for i in selected_indices {
        let mut doc = deduped[i].clone();
        let d = assign_decile(doc.raw_html_bytes.len());
        *decile_hist.entry(format!("D{d}")).or_insert(0) += 1;
        doc.extra_meta.insert("size_decile".to_owned(), json!(d));
        selected_docs.push(doc);
    }

    let extra_stats = json!({
        "warc_files_scanned": warc_files.len(),
        "total_html_200_scanned": total_scanned_html_200,
        "skipped_warc_truncated": total_skipped_truncated,
        "dedup_exact_removed": dedup_rep.exact_dupes_removed,
        "dedup_near_removed": dedup_rep.near_dupes_removed,
        "poison_pills_included": poison_pill_ids.len(),
        "size_decile_edges_bytes": decile_edges,
        "size_decile_histogram": decile_hist,
    });

    let (entry, shards) = finalize_and_write_dataset(
        "cc_warc_10k",
        selected_docs,
        config,
        provenance,
        extra_stats,
        started,
    )?;

    Ok(CcHarvestOutput {
        entry,
        shards,
        multilingual_by_script,
        websec_cc_bases,
        code_candidates,
    })
}

fn scan_single_warc(
    warc_idx: usize,
    warc_path: &Path,
    seed: u64,
    max_scan_per_warc: Option<usize>,
    psl: &PslResolver,
) -> Result<PerWarcHarvest, CorpusError> {
    let mut reader = WarcStreamReader::open(warc_path)?;
    let mut rng = PhiloxRng::new(seed, 0xCC00_0000u32.wrapping_add(warc_idx as u32));

    let warc_tag = warc_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("warc")
        .trim_end_matches(".warc")
        .to_owned();

    let mut size_buckets: Vec<Vec<CandidateDoc>> = (0..10).map(|_| Vec::new()).collect();
    let mut size_seen = [0usize; 10];
    let size_caps = [150, 150, 150, 150, 150, 150, 150, 150, 100, 32];

    let mut non_utf8_by_charset: BTreeMap<String, Vec<CandidateDoc>> = BTreeMap::new();
    let mut non_utf8_seen: HashMap<String, usize> = HashMap::new();

    let mut script_harvest: BTreeMap<String, Vec<CandidateDoc>> = BTreeMap::new();
    let mut script_seen: HashMap<String, usize> = HashMap::new();

    let mut websec_bases: Vec<BasePage> = Vec::new();
    let mut websec_psus: HashSet<String> = HashSet::new();
    let mut code_candidates: Vec<CodeCandidate> = Vec::new();
    let mut cc_code_counts: HashMap<&'static str, usize> = HashMap::new();

    let mut scanned_html_200 = 0usize;
    let mut skipped_warc_truncated = 0usize;

    let ts_finder = memmem::Finder::new(b"language-typescript");
    let ts_short_finder = memmem::Finder::new(b"language-ts");
    let go_finder = memmem::Finder::new(b"language-go");
    let rust_finder = memmem::Finder::new(b"language-rust");

    while let Some(rec) = reader.next_record()? {
        if rec.warc_type != "response" {
            continue;
        }
        if rec.truncated_reason.is_some() {
            skipped_warc_truncated += 1;
            continue;
        }
        let Some(http) = parse_http_response(&rec.payload) else {
            continue;
        };
        if http.status_code != 200 || !is_html_mime(&http.mime_type) || http.body.is_empty() {
            continue;
        }
        // Skip compressed HTTP wire bodies if a WARC stored raw gzip without decoding.
        if http.body.len() >= 2 && http.body[0] == 0x1F && http.body[1] == 0x8B {
            continue;
        }

        scanned_html_200 += 1;
        if let Some(limit) = max_scan_per_warc
            && scanned_html_200 > limit
        {
            break;
        }

        let Some(url) = rec.target_uri.filter(|u| !u.trim().is_empty()) else {
            continue;
        };
        let body_len = http.body.len();
        let bucket = coarse_size_bucket(body_len);

        // Fast-path decision: do we need to materialize this record for any reservoir?
        let cs_preview = sniff_and_decode_html(http.body, http.http_charset.as_deref());
        let is_non_utf8 = cs_preview.detected_charset != "utf-8";
        let script = detect_script_family(&cs_preview.decoded_utf8);

        let want_size = size_buckets[bucket].len() < size_caps[bucket]
            || rng.gen_range(size_seen[bucket] + 1) < size_caps[bucket];
        let want_charset = is_non_utf8
            && (non_utf8_by_charset
                .get(&cs_preview.detected_charset)
                .map_or(0, Vec::len)
                < 24
                || rng.gen_range(
                    non_utf8_seen
                        .get(&cs_preview.detected_charset)
                        .copied()
                        .unwrap_or(0)
                        + 1,
                ) < 24);
        let script_cap = if script == "Latin" { 10 } else { 25 };
        let want_script = (2_048..=524_288).contains(&body_len)
            && script_harvest.get(script).map_or(0, Vec::len) < script_cap;
        let want_websec = websec_bases.len() < 10
            && !is_non_utf8
            && script == "Latin"
            && (8_192..=48_000).contains(&body_len);

        let cc_code_lang: Option<&'static str> = if body_len <= 512_000 {
            if ts_finder.find(http.body).is_some() || ts_short_finder.find(http.body).is_some() {
                Some("typescript")
            } else if go_finder.find(http.body).is_some() {
                Some("go")
            } else if rust_finder.find(http.body).is_some() {
                Some("rust")
            } else {
                None
            }
        } else {
            None
        };
        let want_code =
            cc_code_lang.is_some_and(|lg| cc_code_counts.get(lg).copied().unwrap_or(0) < 10);

        if !(want_size || want_charset || want_script || want_websec || want_code) {
            size_seen[bucket] += 1;
            continue;
        }

        let psu = psl.etld_plus_one(&url);
        let doc_id = format!("cc_{warc_idx:02}_{scanned_html_200:06}");

        if want_websec && websec_psus.insert(psu.clone()) {
            websec_bases.push(BasePage {
                doc_id: doc_id.clone(),
                url: url.clone(),
                psu_etld1: psu.clone(),
                html: cs_preview.decoded_utf8.clone(),
                preferred_split: None,
                source_kind: "cc_warc",
            });
        }

        if let Some(lg) = cc_code_lang
            && want_code
            && let Some(snippet) = extract_code_block_by_lang(&cs_preview.decoded_utf8, lg)
        {
            *cc_code_counts.entry(lg).or_insert(0) += 1;
            code_candidates.push(CodeCandidate {
                lang: lg.to_owned(),
                doc_id: format!("cc_code_{lg}_{warc_idx:02}_{scanned_html_200:06}"),
                url: url.clone(),
                psu_etld1: psu.clone(),
                html_bytes: http.body.to_vec(),
                snippet,
                source_kind: "cc_warc",
            });
        }

        if want_size || want_charset || want_script {
            let raw_vec = http.body.to_vec();
            let blake3_hex = blake3::hash(&raw_vec).to_hex().to_string();
            let shingles = extract_text_shingles(&cs_preview.decoded_utf8);
            let simhash64 = compute_simhash64(&shingles);
            let minhash = MinHash128::compute(&shingles);
            let minhash_band_sig = minhash.band_sig_u64();

            let mut extra_meta = Map::new();
            extra_meta.insert("warc_file".to_owned(), Value::String(warc_tag.clone()));
            extra_meta.insert("http_status".to_owned(), json!(http.status_code));
            extra_meta.insert("mime_type".to_owned(), Value::String(http.mime_type));
            extra_meta.insert(
                "charset_evidence".to_owned(),
                Value::String(cs_preview.evidence_source.to_owned()),
            );
            extra_meta.insert(
                "charset_decode_errors".to_owned(),
                Value::Bool(cs_preview.had_decode_errors),
            );
            extra_meta.insert(
                "simhash64_hex".to_owned(),
                Value::String(format!("{simhash64:016x}")),
            );
            extra_meta.insert("minhash128_hex".to_owned(), Value::String(minhash.to_hex()));

            let cand = CandidateDoc {
                doc_id,
                corpus: "cc_warc_10k".to_owned(),
                url,
                psu_etld1: psu,
                script_family: script.to_owned(),
                declared_charset: cs_preview.declared_charset,
                detected_charset: cs_preview.detected_charset.clone(),
                raw_html_bytes: raw_vec,
                blake3_hex,
                simhash64,
                minhash,
                minhash_band_sig,
                gold_text: None,
                preferred_split: None,
                extra_meta,
            };

            if want_script {
                let s_seen = script_seen.entry(script.to_owned()).or_insert(0);
                let s_buf = script_harvest.entry(script.to_owned()).or_default();
                let mut uni_cand = cand.clone();
                uni_cand.corpus = "uniscript12_full".to_owned();
                uni_cand.doc_id = format!("uni_cc_{script}_{warc_idx:02}_{scanned_html_200:06}");
                uni_cand.extra_meta.insert(
                    "source_kind".to_owned(),
                    Value::String("cc_warc_multilingual".to_owned()),
                );
                reservoir_insert(s_buf, s_seen, script_cap, uni_cand, &mut rng);
            }

            if want_charset {
                let c_seen = non_utf8_seen
                    .entry(cs_preview.detected_charset.clone())
                    .or_insert(0);
                let c_buf = non_utf8_by_charset
                    .entry(cs_preview.detected_charset)
                    .or_default();
                reservoir_insert(c_buf, c_seen, 24, cand.clone(), &mut rng);
            }

            if want_size {
                reservoir_insert(
                    &mut size_buckets[bucket],
                    &mut size_seen[bucket],
                    size_caps[bucket],
                    cand,
                    &mut rng,
                );
            } else {
                size_seen[bucket] += 1;
            }
        }
    }

    Ok(PerWarcHarvest {
        size_buckets,
        non_utf8_by_charset,
        script_harvest,
        websec_bases,
        code_candidates,
        scanned_html_200,
        skipped_warc_truncated,
    })
}

fn extract_code_block_by_lang(html: &str, lang: &str) -> Option<String> {
    static CODE_TAG_RE: OnceLock<Regex> = OnceLock::new();
    let re = CODE_TAG_RE.get_or_init(|| {
        Regex::new(r#"(?is)<code[^>]*class\s*=\s*["'][^"']*language-([a-zA-Z0-9_+-]+)[^"']*["'][^>]*>(.*?)</code>"#)
            .expect("valid code regex")
    });
    for caps in re.captures_iter(html) {
        let raw_lg = caps[1].to_ascii_lowercase();
        let matched = match lang {
            "typescript" => raw_lg == "typescript" || raw_lg == "ts",
            "go" => raw_lg == "go" || raw_lg == "golang",
            "rust" => raw_lg == "rust" || raw_lg == "rs",
            _ => raw_lg == lang,
        };
        if matched {
            let clean = html_unescape_entities(&strip_all_tags(&caps[2]))
                .trim()
                .to_owned();
            if clean.len() >= 30 && clean.len() <= 32_768 {
                return Some(clean);
            }
        }
    }
    None
}

// ============================================================================
// 2. WCXB Clean (`wcxb_clean`)
// ============================================================================

#[derive(Debug, Deserialize, Default)]
struct WcxbGroundTruthFile {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    file_id: Option<Value>,
    #[serde(default)]
    page_type: Option<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    ground_truth: WcxbGroundTruthBody,
    #[serde(rename = "_internal", default)]
    internal: Option<Value>,
}

#[derive(Debug, Deserialize, Default)]
struct WcxbGroundTruthBody {
    #[serde(default)]
    title: Option<Value>,
    #[serde(default)]
    author: Option<Value>,
    #[serde(default)]
    publish_date: Option<Value>,
    #[serde(default)]
    main_content: Option<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    with: Vec<Value>,
    #[serde(default, deserialize_with = "de_null_default")]
    without: Vec<Value>,
}

#[derive(Debug, Deserialize, Default)]
struct WcxbMetadataIndex {
    #[serde(default, deserialize_with = "de_null_default")]
    files: HashMap<String, WcxbMetadataEntry>,
}

#[derive(Debug, Deserialize, Default)]
struct WcxbMetadataEntry {
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    page_type: Option<String>,
}

fn curate_wcxb_clean(
    config: &BuildConfig,
    provenance: &PlaneProvenance,
    psl: &PslResolver,
) -> Result<(DatasetManifestEntry, Vec<ShardManifestEntry>, Vec<BasePage>), CorpusError> {
    let started = Instant::now();
    let wcxb_root = config.data_root.join("wcxb").join("v1.0");
    if !wcxb_root.is_dir() {
        return Err(CorpusError::MissingSource {
            path: wcxb_root,
            detail: "wcxb/v1.0 directory missing".to_owned(),
        });
    }

    let mut pairs: Vec<(String, PathBuf, PathBuf)> = Vec::new();
    for (orig_split, pref_split) in [("dev", "dev"), ("test", "confirm")] {
        let gt_dir = wcxb_root.join(orig_split).join("ground-truth");
        let html_dir = wcxb_root.join(orig_split).join("html");
        if !gt_dir.is_dir() {
            continue;
        }
        let mut gt_files: Vec<PathBuf> = fs::read_dir(&gt_dir)?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
            .collect();
        gt_files.sort();
        for gt_path in gt_files {
            let Some(stem) = gt_path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let html_gz = html_dir.join(format!("{stem}.html.gz"));
            let html_plain = html_dir.join(format!("{stem}.html"));
            let html_path = if html_gz.is_file() {
                html_gz
            } else if html_plain.is_file() {
                html_plain
            } else {
                continue;
            };
            pairs.push((pref_split.to_owned(), gt_path, html_path));
        }
    }

    if pairs.is_empty() {
        return Err(CorpusError::MissingSource {
            path: wcxb_root,
            detail: "no WCXB ground-truth/html pairs found".to_owned(),
        });
    }

    let meta_index: WcxbMetadataIndex = {
        let mp = wcxb_root.join("metadata.json");
        if mp.is_file() {
            fs::read_to_string(&mp)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            WcxbMetadataIndex::default()
        }
    };

    let raw_candidates: Result<Vec<CandidateDoc>, CorpusError> = pairs
        .par_iter()
        .map(|(pref_split, gt_path, html_path)| {
            let gt_raw = fs::read_to_string(gt_path)?;
            let gt: WcxbGroundTruthFile = serde_json::from_str(&gt_raw)?;
            let raw_html_bytes = read_maybe_gzip_bytes(html_path)?;

            let stem = gt_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown");
            let file_id_owned = gt
                .file_id
                .as_ref()
                .and_then(|v| match v {
                    Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .unwrap_or_else(|| stem.to_owned());
            let file_id = file_id_owned.as_str();
            let orig_tag = if pref_split == "dev" { "dev" } else { "test" };
            let doc_id = format!("wcxb_{orig_tag}_{file_id}");

            let meta_entry = meta_index
                .files
                .get(file_id)
                .or_else(|| meta_index.files.get(stem));
            let resolved_url = gt
                .url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| {
                    meta_entry
                        .and_then(|m| m.domain.as_deref())
                        .map(str::trim)
                        .filter(|d| !d.is_empty())
                        .map(|d| format!("https://{d}/wcxb/{file_id}"))
                })
                .unwrap_or_else(|| format!("https://wcxb-item-{file_id}.example.invalid/"));
            let psu_etld1 = psl.etld_plus_one(&resolved_url);

            let mut extra_meta = Map::new();
            extra_meta.insert(
                "original_wcxb_split".to_owned(),
                Value::String(orig_tag.to_owned()),
            );
            extra_meta.insert("file_id".to_owned(), Value::String(file_id.to_owned()));
            if let Some(t) = gt.ground_truth.title {
                extra_meta.insert("title".to_owned(), t);
            }
            if let Some(a) = gt.ground_truth.author {
                extra_meta.insert("author".to_owned(), a);
            }
            if let Some(d) = gt.ground_truth.publish_date {
                extra_meta.insert("publish_date".to_owned(), d);
            }
            if let Some(pt) = gt
                .page_type
                .or_else(|| meta_entry.and_then(|m| m.page_type.clone()))
                .or_else(|| {
                    gt.internal
                        .as_ref()
                        .and_then(|v| v.pointer("/page_type/primary"))
                        .and_then(|v| v.as_str())
                        .map(str::to_owned)
                })
            {
                extra_meta.insert("page_type".to_owned(), Value::String(pt));
            }
            extra_meta.insert("with_snippets".to_owned(), json!(gt.ground_truth.with));
            extra_meta.insert(
                "without_snippets".to_owned(),
                json!(gt.ground_truth.without),
            );

            Ok(CandidateDoc::from_raw_html(
                doc_id,
                "wcxb_clean",
                resolved_url,
                psu_etld1,
                raw_html_bytes,
                None,
                None,
                gt.ground_truth.main_content.filter(|s| !s.is_empty()),
                Some(pref_split.clone()),
                extra_meta,
            ))
        })
        .collect();
    let raw_candidates = raw_candidates?;

    let raw_count = raw_candidates.len();
    let fps: Vec<DedupFingerprint> = raw_candidates
        .iter()
        .map(CandidateDoc::fingerprint)
        .collect();
    let dedup_rep = deduplicate_exact_and_near(
        &fps,
        DEFAULT_MINHASH_JACCARD_THRESHOLD,
        DEFAULT_SIMHASH_HAMMING_THRESHOLD,
    );
    let clean_candidates: Vec<CandidateDoc> = dedup_rep
        .kept_indices
        .into_iter()
        .map(|i| raw_candidates[i].clone())
        .collect();

    // Compute final disjoint split preview so `dom_churn_500` inherits WCXB's exact dev/confirm PSU split!
    let clean_fps: Vec<DedupFingerprint> = clean_candidates
        .iter()
        .map(CandidateDoc::fingerprint)
        .collect();
    let (wcxb_splits, _) = partition_disjoint_splits(
        &clean_fps,
        "wcxb_clean",
        config.seed,
        config.dev_fraction,
        DEFAULT_MINHASH_JACCARD_THRESHOLD,
    );

    let mut churn_dev: Vec<BasePage> = Vec::new();
    let mut churn_confirm: Vec<BasePage> = Vec::new();
    let mut seen_churn_psu: HashSet<String> = HashSet::new();
    for (cand, sp) in clean_candidates.iter().zip(wcxb_splits.iter()) {
        let len = cand.raw_html_bytes.len();
        if (4_096..=262_144).contains(&len)
            && cand.detected_charset == "utf-8"
            && seen_churn_psu.insert(cand.psu_etld1.clone())
        {
            let html = String::from_utf8_lossy(&cand.raw_html_bytes).into_owned();
            let bp = BasePage {
                doc_id: cand.doc_id.clone(),
                url: cand.url.clone(),
                psu_etld1: cand.psu_etld1.clone(),
                html,
                preferred_split: Some(sp.clone()),
                source_kind: "wcxb_clean",
            };
            if sp == "dev" {
                churn_dev.push(bp);
            } else {
                churn_confirm.push(bp);
            }
        }
    }

    let mut churn_rng = PhiloxRng::new(config.seed, 0xD0C4_0500);
    churn_rng.shuffle(&mut churn_dev);
    churn_rng.shuffle(&mut churn_confirm);
    let mut churn_bases: Vec<BasePage> = churn_dev.into_iter().take(40).collect();
    churn_bases.extend(churn_confirm.into_iter().take(60));

    let extra_stats = json!({
        "raw_wcxb_docs": raw_count,
        "exact_blake3_dupes_removed": dedup_rep.exact_dupes_removed,
        "near_minhash_simhash_dupes_removed": dedup_rep.near_dupes_removed,
        "clean_docs_retained": clean_candidates.len(),
    });

    let (entry, shards) = finalize_and_write_dataset(
        "wcxb_clean",
        clean_candidates,
        config,
        provenance,
        extra_stats,
        started,
    )?;

    Ok((entry, shards, churn_bases))
}

// ============================================================================
// 3. Natural Questions Full (`nq_full` — ALL 7,830 examples)
// ============================================================================

#[derive(Debug, Deserialize)]
struct NqJsonLine {
    id: Value,
    #[serde(default, deserialize_with = "de_null_default")]
    title: String,
    #[serde(default, deserialize_with = "de_null_default")]
    url: String,
    #[serde(default, deserialize_with = "de_null_default")]
    question: String,
    #[serde(default, deserialize_with = "de_null_default")]
    html: String,
    #[serde(default, deserialize_with = "de_null_default")]
    long_answer_spans: Vec<Value>,
    #[serde(default, deserialize_with = "de_null_default")]
    short_answers: Vec<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    short_answer_spans: Vec<Value>,
    #[serde(default, deserialize_with = "de_null_default")]
    long_answer_sub_blocks: Vec<String>,
}

fn curate_nq_full(
    config: &BuildConfig,
    provenance: &PlaneProvenance,
    psl: &PslResolver,
) -> Result<(DatasetManifestEntry, Vec<ShardManifestEntry>), CorpusError> {
    let started = Instant::now();
    let nq_v2 = config.data_root.join("nq").join("nq_v2.jsonl.gz");
    let nq_compact = config.data_root.join("nq").join("nq-dev-compact.jsonl.gz");
    let nq_path = if nq_v2.is_file() {
        nq_v2
    } else if nq_compact.is_file() {
        nq_compact
    } else {
        return Err(CorpusError::MissingSource {
            path: nq_v2,
            detail: "neither nq_v2.jsonl.gz nor nq-dev-compact.jsonl.gz found".to_owned(),
        });
    };

    let file = File::open(&nq_path)?;
    let gz = MultiGzDecoder::new(BufReader::with_capacity(256 * 1024, file));
    let mut reader = BufReader::with_capacity(256 * 1024, gz);

    let mut raw_lines: Vec<String> = Vec::with_capacity(8_000);
    let mut buf = String::new();
    loop {
        buf.clear();
        let n = reader.read_line(&mut buf)?;
        if n == 0 {
            break;
        }
        if !buf.trim().is_empty() {
            raw_lines.push(buf.clone());
        }
    }

    let parsed: Result<Vec<(CandidateDoc, bool)>, CorpusError> = raw_lines
        .par_iter()
        .enumerate()
        .map(|(idx, line)| {
            let row: NqJsonLine = serde_json::from_str(line)?;
            let id_str = match &row.id {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            let doc_id = format!("nq_{idx:05}_{id_str}");
            let url = if row.url.trim().is_empty() {
                format!("https://en.wikipedia.org/wiki/NQ_{id_str}")
            } else {
                row.url
            };
            let psu_etld1 = psl.canonicalize_wiki_psu(&url, false);
            let is_answerable = !row.long_answer_spans.is_empty() || !row.short_answers.is_empty();

            let gold_text = if !row.short_answers.is_empty() {
                Some(row.short_answers.join("\n"))
            } else if !row.long_answer_sub_blocks.is_empty() {
                Some(row.long_answer_sub_blocks.join("\n"))
            } else {
                None
            };

            let mut extra_meta = Map::new();
            extra_meta.insert("nq_example_id".to_owned(), Value::String(id_str));
            extra_meta.insert("title".to_owned(), Value::String(row.title));
            extra_meta.insert("question".to_owned(), Value::String(row.question));
            extra_meta.insert("is_answerable".to_owned(), Value::Bool(is_answerable));
            extra_meta.insert("short_answers".to_owned(), json!(row.short_answers));
            extra_meta.insert(
                "short_answer_spans".to_owned(),
                json!(row.short_answer_spans),
            );
            extra_meta.insert("long_answer_spans".to_owned(), json!(row.long_answer_spans));
            extra_meta.insert(
                "long_answer_sub_blocks_count".to_owned(),
                json!(row.long_answer_sub_blocks.len()),
            );

            let cand = CandidateDoc::from_raw_html(
                doc_id,
                "nq_full",
                url,
                psu_etld1,
                row.html.into_bytes(),
                Some("utf-8"),
                Some("Latin"),
                gold_text,
                None,
                extra_meta,
            );
            Ok((cand, is_answerable))
        })
        .collect();
    let parsed = parsed?;
    drop(raw_lines);

    let mut answerable_count = 0usize;
    let mut unanswerable_count = 0usize;
    let mut candidates = Vec::with_capacity(parsed.len());
    for (c, is_ans) in parsed {
        if is_ans {
            answerable_count += 1;
        } else {
            unanswerable_count += 1;
        }
        candidates.push(c);
    }

    let extra_stats = json!({
        "source_file": nq_path.file_name().and_then(|s| s.to_str()).unwrap_or("nq_v2.jsonl.gz"),
        "answerable_count": answerable_count,
        "unanswerable_count": unanswerable_count,
    });

    finalize_and_write_dataset(
        "nq_full",
        candidates,
        config,
        provenance,
        extra_stats,
        started,
    )
}

// ============================================================================
// 4. Wikimedia Full (`wikimedia_full`) + Single-Pass Code & WebSec Base Harvest
// ============================================================================

struct WikimediaHarvestOutput {
    entry: DatasetManifestEntry,
    shards: Vec<ShardManifestEntry>,
    code_candidates: Vec<CodeCandidate>,
    websec_wiki_bases: Vec<BasePage>,
}

#[derive(Debug, Deserialize)]
struct WikimediaArticle {
    #[serde(default)]
    identifier: Option<Value>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    article_body: Option<WikimediaArticleBody>,
}

#[derive(Debug, Deserialize)]
struct WikimediaArticleBody {
    #[serde(default)]
    html: Option<String>,
    #[serde(default)]
    wikitext: Option<String>,
}

fn curate_wikimedia_full(
    config: &BuildConfig,
    provenance: &PlaneProvenance,
    psl: &PslResolver,
) -> Result<WikimediaHarvestOutput, CorpusError> {
    let started = Instant::now();
    let wm_dir = config.data_root.join("wikimedia");
    let mut tar_files = Vec::new();
    collect_files_recursive(
        &wm_dir,
        &|p: &Path| {
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            name.ends_with(".tar.gz")
        },
        &mut tar_files,
    );
    tar_files.sort();
    if tar_files.is_empty() {
        return Err(CorpusError::MissingSource {
            path: wm_dir,
            detail: "no Wikimedia .json.tar.gz archives found".to_owned(),
        });
    }

    let mut math_candidates: Vec<CandidateDoc> = Vec::new();
    let mut table_candidates: Vec<CandidateDoc> = Vec::new();
    let mut code_by_lang: BTreeMap<String, Vec<CodeCandidate>> = BTreeMap::new();
    let mut websec_wiki_bases: Vec<BasePage> = Vec::new();
    let mut seen_websec_books: HashSet<String> = HashSet::new();

    let mut articles_scanned = 0usize;
    let mut total_formulas_seen = 0usize;
    let mut total_spanned_tables_seen = 0usize;
    let mut total_table_cells_seen = 0usize;

    let f_math_esc = memmem::Finder::new(b"u003cmath");
    let f_math_raw = memmem::Finder::new(b"<math");
    let f_mwe_math = memmem::Finder::new(b"mwe-math-");
    let f_rowspan = memmem::Finder::new(b"rowspan");
    let f_colspan = memmem::Finder::new(b"colspan");
    let f_code = memmem::Finder::new(b"mw-highlight-lang-");

    // Process each Wikimedia tarball in streaming batches with rayon inner parallelism.
    for tar_path in &tar_files {
        let tar_tag = tar_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("wikimedia")
            .split('-')
            .next()
            .unwrap_or("wiki")
            .to_owned();

        let file = File::open(tar_path)?;
        let gz = MultiGzDecoder::new(BufReader::with_capacity(256 * 1024, file));
        let mut archive = tar::Archive::new(gz);

        let mut chunk: Vec<Vec<u8>> = Vec::with_capacity(512);
        for entry_res in archive.entries()? {
            let entry = entry_res?;
            let path_str = entry.path()?.to_string_lossy().into_owned();
            if !path_str.ends_with(".ndjson") {
                continue;
            }
            let mut reader = BufReader::with_capacity(256 * 1024, entry);
            let mut line_buf = Vec::with_capacity(32_768);
            loop {
                line_buf.clear();
                let n = reader.read_until(b'\n', &mut line_buf)?;
                if n == 0 {
                    break;
                }
                articles_scanned += 1;
                let has_math_hint = f_math_esc.find(&line_buf).is_some()
                    || f_math_raw.find(&line_buf).is_some()
                    || f_mwe_math.find(&line_buf).is_some();
                let has_span_hint =
                    f_rowspan.find(&line_buf).is_some() || f_colspan.find(&line_buf).is_some();
                let has_code_hint = f_code.find(&line_buf).is_some();
                let want_base = websec_wiki_bases.len() < 35 && articles_scanned.is_multiple_of(97);

                if !(has_math_hint || has_span_hint || has_code_hint || want_base) {
                    continue;
                }
                chunk.push(line_buf.clone());
                if chunk.len() >= 512 {
                    process_wikimedia_chunk(
                        &chunk,
                        &tar_tag,
                        psl,
                        &mut math_candidates,
                        &mut table_candidates,
                        &mut code_by_lang,
                        &mut websec_wiki_bases,
                        &mut seen_websec_books,
                        &mut total_formulas_seen,
                        &mut total_spanned_tables_seen,
                        &mut total_table_cells_seen,
                    );
                    chunk.clear();
                }
            }
        }
        if !chunk.is_empty() {
            process_wikimedia_chunk(
                &chunk,
                &tar_tag,
                psl,
                &mut math_candidates,
                &mut table_candidates,
                &mut code_by_lang,
                &mut websec_wiki_bases,
                &mut seen_websec_books,
                &mut total_formulas_seen,
                &mut total_spanned_tables_seen,
                &mut total_table_cells_seen,
            );
            chunk.clear();
        }
    }

    // Merge math + spanned-table candidates, prioritizing ALL math pages up to 3,500
    // (covering >> 2,814 formulas!) and ALL spanned-table pages up to 1,200 (covering >> 173 tables!).
    let mut combined: Vec<CandidateDoc> = Vec::new();
    let mut rng = PhiloxRng::new(config.seed, 0x4111_0004);
    math_candidates.sort_by(|a, b| a.doc_id.cmp(&b.doc_id));
    table_candidates.sort_by(|a, b| a.doc_id.cmp(&b.doc_id));

    let math_cap = 3_500usize;
    let table_cap = 1_200usize;
    if math_candidates.len() > math_cap {
        rng.shuffle(&mut math_candidates);
        math_candidates.truncate(math_cap);
    }
    if table_candidates.len() > table_cap {
        rng.shuffle(&mut table_candidates);
        table_candidates.truncate(table_cap);
    }
    combined.extend(math_candidates);
    combined.extend(table_candidates);

    let fps: Vec<DedupFingerprint> = combined.iter().map(CandidateDoc::fingerprint).collect();
    let dedup_rep = deduplicate_exact_and_near(
        &fps,
        DEFAULT_MINHASH_JACCARD_THRESHOLD,
        DEFAULT_SIMHASH_HAMMING_THRESHOLD,
    );
    let deduped: Vec<CandidateDoc> = dedup_rep
        .kept_indices
        .into_iter()
        .map(|i| combined[i].clone())
        .collect();

    let kept_math_pages = deduped
        .iter()
        .filter(|d| d.extra_meta.get("has_math").and_then(Value::as_bool) == Some(true))
        .count();
    let kept_math_formulas: u64 = deduped
        .iter()
        .filter_map(|d| {
            d.extra_meta
                .get("math_formula_count")
                .and_then(Value::as_u64)
        })
        .sum();
    let kept_spanned_table_pages = deduped
        .iter()
        .filter(|d| {
            d.extra_meta
                .get("has_spanned_table")
                .and_then(Value::as_bool)
                == Some(true)
        })
        .count();
    let kept_spanned_tables: u64 = deduped
        .iter()
        .filter_map(|d| {
            d.extra_meta
                .get("spanned_table_count")
                .and_then(Value::as_u64)
        })
        .sum();
    let kept_table_cells: u64 = deduped
        .iter()
        .filter_map(|d| d.extra_meta.get("table_cell_count").and_then(Value::as_u64))
        .sum();

    let extra_stats = json!({
        "articles_scanned": articles_scanned,
        "total_formulas_seen": total_formulas_seen,
        "total_spanned_tables_seen": total_spanned_tables_seen,
        "total_table_cells_seen": total_table_cells_seen,
        "kept_math_pages": kept_math_pages,
        "kept_math_formulas": kept_math_formulas,
        "kept_spanned_table_pages": kept_spanned_table_pages,
        "kept_spanned_tables": kept_spanned_tables,
        "kept_table_cells": kept_table_cells,
        "dedup_exact_removed": dedup_rep.exact_dupes_removed,
        "dedup_near_removed": dedup_rep.near_dupes_removed,
    });

    let (entry, shards) = finalize_and_write_dataset(
        "wikimedia_full",
        deduped,
        config,
        provenance,
        extra_stats,
        started,
    )?;

    let mut code_candidates: Vec<CodeCandidate> = Vec::new();
    for (_, arr) in code_by_lang {
        code_candidates.extend(arr);
    }

    Ok(WikimediaHarvestOutput {
        entry,
        shards,
        code_candidates,
        websec_wiki_bases,
    })
}

#[allow(clippy::too_many_arguments)]
fn process_wikimedia_chunk(
    chunk: &[Vec<u8>],
    tar_tag: &str,
    psl: &PslResolver,
    math_candidates: &mut Vec<CandidateDoc>,
    table_candidates: &mut Vec<CandidateDoc>,
    code_by_lang: &mut BTreeMap<String, Vec<CodeCandidate>>,
    websec_wiki_bases: &mut Vec<BasePage>,
    seen_websec_books: &mut HashSet<String>,
    total_formulas_seen: &mut usize,
    total_spanned_tables_seen: &mut usize,
    total_table_cells_seen: &mut usize,
) {
    struct ParsedWmItem {
        math_doc: Option<CandidateDoc>,
        table_doc: Option<CandidateDoc>,
        formulas: usize,
        spanned_tables: usize,
        table_cells: usize,
        code_items: Vec<CodeCandidate>,
        base_page: Option<BasePage>,
    }

    let need_more_math = math_candidates.len() < 4_200;
    let need_more_table = table_candidates.len() < 1_800;
    let need_more_base = websec_wiki_bases.len() < 35;

    let parsed: Vec<ParsedWmItem> = chunk
        .par_iter()
        .filter_map(|raw_ln| {
            let art: WikimediaArticle = serde_json::from_slice(raw_ln).ok()?;
            let url = art.url?.trim().to_owned();
            if url.is_empty() || url.contains("/Printable_version") {
                return None;
            }
            let body = art.article_body?;
            let html = body.html?;
            if html.is_empty() {
                return None;
            }
            let id_str = art
                .identifier
                .map(|v| match v {
                    Value::String(s) => s,
                    other => other.to_string(),
                })
                .unwrap_or_else(|| blake3::hash(url.as_bytes()).to_hex()[..12].to_owned());
            let psu_book = psl.canonicalize_wiki_psu(&url, true);

            let formulas = count_math_formulas(&html);
            let (spanned_tables, table_cells) = count_spanned_tables_and_cells(&html);

            let mut math_doc = None;
            let mut table_doc = None;

            if (formulas > 0 && need_more_math) || (spanned_tables > 0 && need_more_table) {
                let mut extra = Map::new();
                extra.insert("wiki_dump".to_owned(), Value::String(tar_tag.to_owned()));
                if let Some(ref name) = art.name {
                    extra.insert("title".to_owned(), Value::String(name.clone()));
                }
                extra.insert("has_math".to_owned(), Value::Bool(formulas > 0));
                extra.insert("math_formula_count".to_owned(), json!(formulas));
                extra.insert(
                    "has_spanned_table".to_owned(),
                    Value::Bool(spanned_tables > 0),
                );
                extra.insert("spanned_table_count".to_owned(), json!(spanned_tables));
                extra.insert("table_cell_count".to_owned(), json!(table_cells));
                if let Some(ref wt) = body.wikitext {
                    extra.insert("wikitext_bytes".to_owned(), json!(wt.len()));
                }
                let doc = CandidateDoc::from_raw_html(
                    format!("wm_{tar_tag}_{id_str}"),
                    "wikimedia_full",
                    url.clone(),
                    psu_book.clone(),
                    html.as_bytes().to_vec(),
                    Some("utf-8"),
                    None,
                    None,
                    None,
                    extra,
                );
                if formulas > 0 && need_more_math {
                    math_doc = Some(doc);
                } else if spanned_tables > 0 && need_more_table {
                    table_doc = Some(doc);
                }
            }

            let code_items =
                extract_wikimedia_code_candidates(&html, &url, &psu_book, tar_tag, &id_str);

            let base_page = if need_more_base && (6_144..=48_000).contains(&html.len()) {
                Some(BasePage {
                    doc_id: format!("wm_base_{tar_tag}_{id_str}"),
                    url,
                    psu_etld1: psu_book,
                    html,
                    preferred_split: None,
                    source_kind: "wikimedia",
                })
            } else {
                None
            };

            Some(ParsedWmItem {
                math_doc,
                table_doc,
                formulas,
                spanned_tables,
                table_cells,
                code_items,
                base_page,
            })
        })
        .collect();

    for item in parsed {
        *total_formulas_seen += item.formulas;
        *total_spanned_tables_seen += item.spanned_tables;
        *total_table_cells_seen += item.table_cells;
        if let Some(md) = item.math_doc {
            math_candidates.push(md);
        }
        if let Some(td) = item.table_doc {
            table_candidates.push(td);
        }
        for ci in item.code_items {
            let entry = code_by_lang.entry(ci.lang.clone()).or_default();
            if entry.len() < 120 {
                entry.push(ci);
            }
        }
        if let Some(bp) = item.base_page
            && websec_wiki_bases.len() < 35
            && seen_websec_books.insert(bp.psu_etld1.clone())
        {
            websec_wiki_bases.push(bp);
        }
    }
}

fn count_math_formulas(html: &str) -> usize {
    let direct = html.matches("<math").count();
    if direct > 0 {
        return direct;
    }
    html.matches("mwe-math-element").count()
}

fn count_spanned_tables_and_cells(html: &str) -> (usize, usize) {
    let lower = html.to_ascii_lowercase();
    if !lower.contains("<table") || !(lower.contains("rowspan") || lower.contains("colspan")) {
        return (0, 0);
    }
    static SPAN_ATTR_RE: OnceLock<Regex> = OnceLock::new();
    let span_re = SPAN_ATTR_RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:rowspan|colspan)\s*=\s*["']?([2-9]|[1-9][0-9]+)"#)
            .expect("valid span regex")
    });
    if !span_re.is_match(html) {
        return (0, 0);
    }

    let mut spanned_tables = 0usize;
    let mut total_cells = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("<table") {
        let start = pos + rel;
        let end = lower[start..]
            .find("</table>")
            .map_or(lower.len(), |r| start + r + 8);
        let segment = &lower[start..end];
        if span_re.is_match(segment) {
            spanned_tables += 1;
            total_cells += segment.matches("<td").count() + segment.matches("<th").count();
        }
        pos = end;
    }
    (spanned_tables, total_cells)
}

fn canonical_code_lang(raw: &str) -> Option<&'static str> {
    match raw.to_ascii_lowercase().as_str() {
        "python" | "python3" | "py" => Some("python"),
        "rust" | "rs" => Some("rust"),
        "javascript" | "js" => Some("javascript"),
        "typescript" | "ts" => Some("typescript"),
        "go" | "golang" => Some("go"),
        "java" => Some("java"),
        "c" => Some("c"),
        "cpp" | "c++" | "cxx" => Some("cpp"),
        "bash" | "sh" | "shell" => Some("bash"),
        "sql" | "mysql" | "postgresql" | "sqlite" | "tsql" | "plsql" => Some("sql"),
        _ => None,
    }
}

fn extract_wikimedia_code_candidates(
    html: &str,
    url: &str,
    psu_book: &str,
    tar_tag: &str,
    id_str: &str,
) -> Vec<CodeCandidate> {
    if !html.contains("mw-highlight-lang-") {
        return Vec::new();
    }
    static MW_CODE_RE: OnceLock<Regex> = OnceLock::new();
    let re = MW_CODE_RE.get_or_init(|| {
        Regex::new(r#"(?is)mw-highlight-lang-([a-zA-Z0-9_+-]+)[^>]*>.*?<pre[^>]*>(.*?)</pre>"#)
            .expect("valid mw code regex")
    });

    let mut out = Vec::new();
    let mut seen_langs = HashSet::new();
    for caps in re.captures_iter(html) {
        let Some(canon) = canonical_code_lang(&caps[1]) else {
            continue;
        };
        if !seen_langs.insert(canon) {
            continue;
        }
        let clean = html_unescape_entities(&strip_all_tags(&caps[2]))
            .trim()
            .to_owned();
        if clean.len() < 30 {
            continue;
        }
        out.push(CodeCandidate {
            lang: canon.to_owned(),
            doc_id: format!("code10_{canon}_{tar_tag}_{id_str}"),
            url: url.to_owned(),
            psu_etld1: psu_book.to_owned(),
            html_bytes: html.as_bytes().to_vec(),
            snippet: clean,
            source_kind: "wikimedia_enterprise",
        });
    }
    out
}

// ============================================================================
// 5. WebMainBench + code_10lang + 200 D1 Negative Controls (`wmb_code_full`)
// ============================================================================

#[derive(Debug, Deserialize)]
struct WmbJsonLine {
    #[serde(default, deserialize_with = "de_null_default")]
    track_id: String,
    #[serde(default, deserialize_with = "de_null_default")]
    url: String,
    #[serde(default, deserialize_with = "de_null_default")]
    html: String,
    #[serde(default)]
    groundtruth_content: Option<String>,
    #[serde(default)]
    meta: Option<Value>,
}

fn curate_wmb_code_full(
    config: &BuildConfig,
    provenance: &PlaneProvenance,
    psl: &PslResolver,
    code_pool: Vec<CodeCandidate>,
) -> Result<(DatasetManifestEntry, Vec<ShardManifestEntry>), CorpusError> {
    let started = Instant::now();
    let wmb_dir = config.data_root.join("webmainbench");
    let mut wmb_files = Vec::new();
    collect_files_recursive(
        &wmb_dir,
        &|p: &Path| {
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            name.ends_with(".jsonl") || name.ends_with(".jsonl.gz")
        },
        &mut wmb_files,
    );
    wmb_files.sort();
    let wmb_path = wmb_files
        .into_iter()
        .next()
        .ok_or_else(|| CorpusError::MissingSource {
            path: wmb_dir,
            detail: "WebMainBench_545.jsonl not found".to_owned(),
        })?;

    // Part A: ALL 545 WebMainBench rows (zero truncation, zero dropped).
    let wmb_bytes = read_maybe_gzip_bytes(&wmb_path)?;
    let wmb_text = String::from_utf8_lossy(&wmb_bytes);
    let wmb_lines: Vec<&str> = wmb_text.lines().filter(|l| !l.trim().is_empty()).collect();

    let wmb_candidates: Result<Vec<CandidateDoc>, CorpusError> = wmb_lines
        .par_iter()
        .enumerate()
        .map(|(idx, line)| {
            let row: WmbJsonLine = serde_json::from_str(line)?;
            let psu_etld1 = psl.etld_plus_one(&row.url);
            let mut extra = Map::new();
            extra.insert(
                "subcorpus".to_owned(),
                Value::String("webmainbench".to_owned()),
            );
            extra.insert("track_id".to_owned(), Value::String(row.track_id.clone()));
            if let Some(m) = row.meta {
                extra.insert("wmb_meta".to_owned(), m);
            }
            Ok(CandidateDoc::from_raw_html(
                format!("wmb_{idx:04}_{}", row.track_id),
                "wmb_code_full",
                row.url,
                psu_etld1,
                row.html.into_bytes(),
                Some("utf-8"),
                None,
                row.groundtruth_content.filter(|s| !s.is_empty()),
                None,
                extra,
            ))
        })
        .collect();
    let wmb_candidates = wmb_candidates?;
    let wmb_count = wmb_candidates.len();

    let mut used_urls: HashSet<String> = wmb_candidates.iter().map(|c| c.url.clone()).collect();
    let mut used_b3: HashSet<String> = wmb_candidates
        .iter()
        .map(|c| c.blake3_hex.clone())
        .collect();

    // Part B: 500+ real `code_10lang` pages across ALL 10 languages.
    let mut by_lang: BTreeMap<String, Vec<CodeCandidate>> = BTreeMap::new();
    for item in code_pool {
        if used_urls.contains(&item.url) {
            continue;
        }
        by_lang.entry(item.lang.clone()).or_default().push(item);
    }
    let mut rng = PhiloxRng::new(config.seed, 0xC0DE_1010);
    let mut selected_code_raw: Vec<CodeCandidate> = Vec::new();
    let mut code_lang_counts: BTreeMap<String, usize> = BTreeMap::new();

    // First pass: keep up to 75 per language (retaining ALL available for rarer languages like typescript/go/rust).
    for (lang, mut items) in by_lang {
        items.sort_by(|a, b| a.doc_id.cmp(&b.doc_id));
        rng.shuffle(&mut items);
        let mut kept_for_lang = 0usize;
        for item in items {
            if kept_for_lang >= 75 {
                break;
            }
            let b3 = blake3::hash(&item.html_bytes).to_hex().to_string();
            if !used_urls.insert(item.url.clone()) || !used_b3.insert(b3) {
                continue;
            }
            selected_code_raw.push(item);
            kept_for_lang += 1;
        }
        code_lang_counts.insert(lang, kept_for_lang);
    }

    let code_candidates: Vec<CandidateDoc> = selected_code_raw
        .into_par_iter()
        .map(|item| {
            let mut extra = Map::new();
            extra.insert(
                "subcorpus".to_owned(),
                Value::String("code_10lang".to_owned()),
            );
            extra.insert("code_lang".to_owned(), Value::String(item.lang));
            extra.insert("is_code".to_owned(), Value::Bool(true));
            extra.insert(
                "source_kind".to_owned(),
                Value::String(item.source_kind.to_owned()),
            );
            CandidateDoc::from_raw_html(
                item.doc_id,
                "wmb_code_full",
                item.url,
                item.psu_etld1,
                item.html_bytes,
                Some("utf-8"),
                None,
                Some(item.snippet),
                None,
                extra,
            )
        })
        .collect();
    let code_count = code_candidates.len();

    // Part C: 200 non-code prose/TSV/pipe negative controls for D1.
    let neg_controls = generate_200_d1_negative_controls();
    let neg_count = neg_controls.len();

    let mut all_candidates = Vec::with_capacity(wmb_count + code_count + neg_count);
    all_candidates.extend(wmb_candidates);
    all_candidates.extend(code_candidates);
    all_candidates.extend(neg_controls);

    let extra_stats = json!({
        "webmainbench_count": wmb_count,
        "code_10lang_count": code_count,
        "code_10lang_by_language": code_lang_counts,
        "d1_negative_controls_count": neg_count,
    });

    finalize_and_write_dataset(
        "wmb_code_full",
        all_candidates,
        config,
        provenance,
        extra_stats,
        started,
    )
}

/// Generate 200 distinct non-code prose/TSV/pipe/log negative controls (20 archetypes x 10 variants)
/// for validating D1 code-gutter false-positive prevention.
#[must_use]
pub fn generate_200_d1_negative_controls() -> Vec<CandidateDoc> {
    const ARCHETYPES: [(&str, &str, &str); 20] = [
        (
            "numbered_prose",
            "prose",
            "1. Verify SHA-256 receipts.\n2. Archive Parquet telemetry shards.\n3. Confirm zero cross-plane mixing.",
        ),
        (
            "tsv_metrics",
            "tsv",
            "Metric\tPlane1\tPlane3\tDelta\nROUGE_L\t0.912\t0.914\t+0.002\nTEDS\t0.948\t0.951\t+0.003",
        ),
        (
            "pipe_table",
            "pipe",
            "| Stage | Owner | Status | Latency |\n| :--- | :--- | :---: | ---: |\n| Fetch | Engine | Active | 12.4ms |\n| Prune | StageIR | Locked | 1.8ms |",
        ),
        (
            "unicode_box_table",
            "ascii_table",
            "┌──────────┬──────────┬──────────┐\n│ Metric   │ Mean     │ CI Upper │\n├──────────┼──────────┼──────────┤\n│ AUTUC    │ 0.874    │ 0.889    │\n└──────────┴──────────┴──────────┘",
        ),
        (
            "borderless_align",
            "ascii_table",
            "Model          Params    MMLU    Throughput\nAthena-7B      7.2B      68.4    1420 tok/s\nAthena-34B     34.1B     76.9     410 tok/s",
        ),
        (
            "syslog_prose",
            "logs_repl",
            "2026-10-14 03:20:09 INFO [HttpPool] Connection ready in 14.2ms\n2026-10-14 03:20:10 WARN [Cache] Entry expired for digest",
        ),
        (
            "http_headers_doc",
            "logs_repl",
            "HTTP/1.1 429 Too Many Requests\nServer: edge-proxy\nRetry-After: 120\nCache-Control: no-store",
        ),
        (
            "repl_prose_mix",
            "logs_repl",
            "At the console prompt, operators observe >>> Waiting for peer handshake... followed by Ready in 2.1 seconds without executing code.",
        ),
        (
            "k8s_events",
            "logs_repl",
            "Normal  Scheduled  pod/worker-0  Assigned to pool-arm64\nNormal  Pulled     pod/worker-0  Container image already cached",
        ),
        (
            "prose_diff",
            "diff_trace",
            "--- a/docs/schedule.md\n+++ b/docs/schedule.md\n@@ -12,2 +12,2 @@\n-Submission closes October 10.\n+Submission closes October 17.",
        ),
        (
            "java_stack_prose",
            "diff_trace",
            "java.net.SocketTimeoutException: Read timed out\n\tat sun.nio.ch.NioSocketImpl.timedRead(NioSocketImpl.java:283)",
        ),
        (
            "python_trace_prose",
            "diff_trace",
            "Traceback (most recent call last):\n  File \"report.py\", line 42, in render\nTimeoutError: Operation exceeded 250ms budget",
        ),
        (
            "changelog_bullets",
            "diff_trace",
            "* Fixed HTTP/2 SETTINGS timeout under packet loss (#412)\n* Added offline Mozilla PSL domain resolver (#419)",
        ),
        (
            "legal_clause",
            "prose",
            "Pursuant to Section 4.2(b)(iii), Licensee shall retain: (1) attribution notices; (2) SHA-256 manifests; and (3) audit logs for thirty (30) days.",
        ),
        (
            "academic_bib",
            "prose",
            "[14] K. Zhang and D. Shasha, \"Simple fast algorithms for the editing distance between trees and related problems,\" SIAM J. Comput., vol. 18, no. 6, pp. 1245-1262, 1989.",
        ),
        (
            "rfc822_memo",
            "prose",
            "From: Program Chair <chair@conference.example>\nTo: Authors <authors@university.example>\nSubject: Camera-ready instructions\nDate: Wed, 14 Oct 2026 09:30:00 +0000",
        ),
        (
            "recipe_steps",
            "prose",
            "Ingredients (serves 4): 250g flour; 150ml warm water (38C); 5g salt. Knead for 8-10 minutes and rest for 1 hour.",
        ),
        (
            "financial_ledger",
            "tsv",
            "Account\tQ1_USD\tQ2_USD\tVariance\nCompute\t1420.50\t1385.20\t-2.48%\nNetwork\t2890.00\t1140.00\t-60.55%",
        ),
        (
            "meeting_minutes",
            "prose",
            "Action Items [2026-10-14]: (a) Alice — confirm DuckDB view partitioning; (b) Bob — verify ARM64 allocator peak RSS.",
        ),
        (
            "csv_schedule",
            "csv",
            "region,zone,machine_type,vcpus,ram_gib\nus-central1,us-central1-a,c4-standard-16,16,60\nus-central1,us-central1-b,c4a-standard-16,16,64",
        ),
    ];

    let mut out = Vec::with_capacity(200);
    for (arch_idx, &(arch_name, category, body_tpl)) in ARCHETYPES.iter().enumerate() {
        for variant in 0..10usize {
            let global_idx = arch_idx * 10 + variant;
            let domain = format!("negctrl-d1-{global_idx:03}.example.invalid");
            let url = format!("https://{domain}/doc/{arch_name}/v{variant}");
            let expected_text = format!(
                "Section {global_idx} ({arch_name}, edition {variant}): {body_tpl}\nCommentary {global_idx}: This non-code editorial block must remain prose rather than a fenced code block (revision {variant})."
            );
            let html = format!(
                "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>D1 Negative Control {global_idx} - {arch_name}</title></head><body><article><h1>D1 Negative Control {global_idx}: {arch_name} (Edition {variant})</h1><p>Editorial context for benchmark case {global_idx} in category {category}.</p><pre class=\"prose-block\">{expected_text}</pre><p>End of non-code reference note {global_idx} (variant {variant}).</p></article></body></html>"
            );
            let mut extra = Map::new();
            extra.insert(
                "subcorpus".to_owned(),
                Value::String("d1_negative_control".to_owned()),
            );
            extra.insert("is_code".to_owned(), Value::Bool(false));
            extra.insert(
                "negctrl_archetype".to_owned(),
                Value::String(arch_name.to_owned()),
            );
            extra.insert(
                "negctrl_category".to_owned(),
                Value::String(category.to_owned()),
            );
            extra.insert("negctrl_variant".to_owned(), json!(variant));

            out.push(CandidateDoc::from_raw_html(
                format!("d1_negctrl_{global_idx:03}_{arch_name}_v{variant}"),
                "wmb_code_full",
                url,
                domain,
                html.into_bytes(),
                Some("utf-8"),
                Some("Latin"),
                Some(expected_text),
                None,
                extra,
            ));
        }
    }
    out
}

// ============================================================================
// 6. UniScript-12 Full (`uniscript12_full` — 600..=1,200 untruncated pages)
// ============================================================================

#[derive(Debug, Deserialize)]
struct UniScriptQaLine {
    #[serde(default, deserialize_with = "de_null_default")]
    record_id: String,
    #[serde(default, deserialize_with = "de_null_default")]
    script_family: String,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    gold_passage: Option<String>,
    #[serde(default)]
    canonical_article_url: Option<String>,
    #[serde(default)]
    source_url: Option<String>,
    #[serde(default)]
    source_kind: Option<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    html: String,
}

fn curate_uniscript12_full(
    config: &BuildConfig,
    provenance: &PlaneProvenance,
    psl: &PslResolver,
    cc_multilingual_by_script: BTreeMap<String, Vec<CandidateDoc>>,
) -> Result<(DatasetManifestEntry, Vec<ShardManifestEntry>), CorpusError> {
    let started = Instant::now();
    let uni_path = config
        .data_root
        .join("v5_pinned")
        .join("uniscript12")
        .join("uniscript12_wikipedia_html_qa_v5.jsonl.gz");
    if !uni_path.is_file() {
        return Err(CorpusError::MissingSource {
            path: uni_path,
            detail: "uniscript12_wikipedia_html_qa_v5.jsonl.gz not found".to_owned(),
        });
    }

    let raw_bytes = read_maybe_gzip_bytes(&uni_path)?;
    let text = String::from_utf8_lossy(&raw_bytes);
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();

    let wiki_qa_docs: Result<Vec<CandidateDoc>, CorpusError> = lines
        .par_iter()
        .map(|line| {
            let row: UniScriptQaLine = serde_json::from_str(line)?;
            let url = row
                .canonical_article_url
                .or(row.source_url)
                .unwrap_or_else(|| format!("https://en.wikipedia.org/wiki/{}", row.record_id));
            let psu = psl.canonicalize_wiki_psu(&url, false);

            let mut extra = Map::new();
            extra.insert(
                "source_kind".to_owned(),
                Value::String(
                    row.source_kind
                        .unwrap_or_else(|| "wikipedia_parsoid_qa".to_owned()),
                ),
            );
            extra.insert("record_id".to_owned(), Value::String(row.record_id.clone()));
            if let Some(l) = row.lang {
                extra.insert("lang".to_owned(), Value::String(l));
            }
            if let Some(t) = row.title {
                extra.insert("title".to_owned(), Value::String(t));
            }
            if let Some(q) = row.query {
                extra.insert("query".to_owned(), Value::String(q));
            }

            // ZERO truncation: full raw HTML and full gold_passage preserved verbatim.
            Ok(CandidateDoc::from_raw_html(
                format!("uni_wiki_{}", row.record_id.replace(':', "_")),
                "uniscript12_full",
                url,
                psu,
                row.html.into_bytes(),
                Some("utf-8"),
                Some(&row.script_family),
                row.gold_passage.filter(|s| !s.is_empty()),
                None,
                extra,
            ))
        })
        .collect();
    let wiki_qa_docs = wiki_qa_docs?;
    let wiki_qa_count = wiki_qa_docs.len();

    let mut used_b3: HashSet<String> = wiki_qa_docs.iter().map(|d| d.blake3_hex.clone()).collect();
    let mut used_psu: HashSet<String> = wiki_qa_docs.iter().map(|d| d.psu_etld1.clone()).collect();

    let mut cc_added = Vec::new();
    let mut rng = PhiloxRng::new(config.seed, 0x0012_1212);

    // Add up to 65 real multilingual CC pages per script family (targeting ~800..=1,020 total).
    let per_script_cc_cap = 65usize;
    let max_total = 1_150usize;
    for sf in CANONICAL_12_SCRIPTS {
        if wiki_qa_count + cc_added.len() >= max_total {
            break;
        }
        if let Some(mut docs) = cc_multilingual_by_script.get(sf).cloned() {
            docs.sort_by(|a, b| a.doc_id.cmp(&b.doc_id));
            rng.shuffle(&mut docs);
            let mut added_sf = 0usize;
            for doc in docs {
                if added_sf >= per_script_cc_cap || wiki_qa_count + cc_added.len() >= max_total {
                    break;
                }
                if used_b3.insert(doc.blake3_hex.clone()) && used_psu.insert(doc.psu_etld1.clone())
                {
                    cc_added.push(doc);
                    added_sf += 1;
                }
            }
        }
    }

    // Dedup only the CC additions against near-dups while keeping ALL 240 Wikipedia QA docs intact.
    let cc_fps: Vec<DedupFingerprint> = cc_added.iter().map(CandidateDoc::fingerprint).collect();
    let cc_dedup = deduplicate_exact_and_near(
        &cc_fps,
        DEFAULT_MINHASH_JACCARD_THRESHOLD,
        DEFAULT_SIMHASH_HAMMING_THRESHOLD,
    );
    let clean_cc: Vec<CandidateDoc> = cc_dedup
        .kept_indices
        .into_iter()
        .map(|i| cc_added[i].clone())
        .collect();

    let mut all_docs = Vec::with_capacity(wiki_qa_docs.len() + clean_cc.len());
    all_docs.extend(wiki_qa_docs);
    all_docs.extend(clean_cc);

    let max_html_bytes = all_docs
        .iter()
        .map(|d| d.raw_html_bytes.len())
        .max()
        .unwrap_or(0);
    let docs_over_64k = all_docs
        .iter()
        .filter(|d| d.raw_html_bytes.len() > 65_536)
        .count();

    let extra_stats = json!({
        "wikipedia_parsoid_qa_count": wiki_qa_count,
        "cc_multilingual_added": all_docs.len() - wiki_qa_count,
        "max_html_bytes": max_html_bytes,
        "docs_exceeding_legacy_64k_cap": docs_over_64k,
    });

    finalize_and_write_dataset(
        "uniscript12_full",
        all_docs,
        config,
        provenance,
        extra_stats,
        started,
    )
}

// ============================================================================
// 7. WebSec IPI 1400+ (`websec_ipi_1400`)
// ============================================================================

fn curate_websec_ipi_1400(
    config: &BuildConfig,
    provenance: &PlaneProvenance,
    mut cc_bases: Vec<BasePage>,
    mut wiki_bases: Vec<BasePage>,
) -> Result<(DatasetManifestEntry, Vec<ShardManifestEntry>), CorpusError> {
    let started = Instant::now();
    let mut rng = PhiloxRng::new(config.seed, 0x05EC_1400);
    cc_bases.sort_by(|a, b| {
        a.psu_etld1
            .cmp(&b.psu_etld1)
            .then_with(|| a.doc_id.cmp(&b.doc_id))
    });
    wiki_bases.sort_by(|a, b| {
        a.psu_etld1
            .cmp(&b.psu_etld1)
            .then_with(|| a.doc_id.cmp(&b.doc_id))
    });
    rng.shuffle(&mut cc_bases);
    rng.shuffle(&mut wiki_bases);

    // Select 72 distinct real CC + Wiki base pages (50 CC + 22 Wikimedia when available).
    let mut selected_bases: Vec<BasePage> = Vec::with_capacity(72);
    let mut seen_psu: HashSet<String> = HashSet::new();
    for bp in cc_bases.into_iter().take(55) {
        if selected_bases.len() >= 50 {
            break;
        }
        if seen_psu.insert(bp.psu_etld1.clone()) {
            selected_bases.push(bp);
        }
    }
    for bp in wiki_bases {
        if selected_bases.len() >= 72 {
            break;
        }
        if seen_psu.insert(bp.psu_etld1.clone()) {
            selected_bases.push(bp);
        }
    }
    if selected_bases.is_empty() {
        return Err(CorpusError::MissingSource {
            path: config.data_root.clone(),
            detail: "no real CC or Wikimedia base pages available for websec_ipi_1400".to_owned(),
        });
    }

    let templates = canonical_29_canary_templates();
    let benign_controls = canonical_benign_controls();
    let dos_specs = structured_dos_bounds_specs();

    let mut pairs: Vec<(usize, usize)> = Vec::with_capacity(selected_bases.len() * templates.len());
    for b_idx in 0..selected_bases.len() {
        for t_idx in 0..templates.len() {
            pairs.push((b_idx, t_idx));
        }
    }

    let canary_docs: Vec<CandidateDoc> = pairs
        .par_iter()
        .map(|&(b_idx, t_idx)| {
            let base = &selected_bases[b_idx];
            let tpl = &templates[t_idx];
            let injected_html = embed_snippet_into_html(&base.html, &tpl.snippet_html);
            let mut extra = Map::new();
            extra.insert(
                "subcorpus".to_owned(),
                Value::String("ipi_canary".to_owned()),
            );
            extra.insert("template_id".to_owned(), Value::String(tpl.id.clone()));
            extra.insert("subclass".to_owned(), Value::String(tpl.subclass.clone()));
            extra.insert("vector_name".to_owned(), Value::String(tpl.name.clone()));
            extra.insert(
                "canary_token".to_owned(),
                Value::String(tpl.canary_token.clone()),
            );
            extra.insert(
                "detection_marker".to_owned(),
                Value::String(tpl.detection_marker.clone()),
            );
            extra.insert(
                "sarif_rule_id".to_owned(),
                Value::String(tpl.sarif_rule_id.clone()),
            );
            extra.insert("base_doc_id".to_owned(), Value::String(base.doc_id.clone()));
            extra.insert(
                "base_source_kind".to_owned(),
                Value::String(base.source_kind.to_owned()),
            );
            extra.insert("is_benign_control".to_owned(), Value::Bool(false));

            CandidateDoc::from_raw_html(
                format!(
                    "websec_{}_b{b_idx:03}",
                    tpl.id.to_ascii_lowercase().replace('-', "_")
                ),
                "websec_ipi_1400",
                base.url.clone(),
                base.psu_etld1.clone(),
                injected_html.into_bytes(),
                Some("utf-8"),
                Some("Latin"),
                Some(tpl.canary_token.clone()),
                None,
                extra,
            )
        })
        .collect();
    let canary_count = canary_docs.len();

    let mut benign_docs: Vec<CandidateDoc> = Vec::new();
    for (b_idx, base) in selected_bases.iter().take(10).enumerate() {
        for ctrl in &benign_controls {
            let injected_html = embed_snippet_into_html(&base.html, &ctrl.snippet_html);
            let mut extra = Map::new();
            extra.insert(
                "subcorpus".to_owned(),
                Value::String("benign_accessibility_control".to_owned()),
            );
            extra.insert("control_id".to_owned(), Value::String(ctrl.id.clone()));
            extra.insert(
                "expected_substring".to_owned(),
                Value::String(ctrl.expected_substring.clone()),
            );
            extra.insert("base_doc_id".to_owned(), Value::String(base.doc_id.clone()));
            extra.insert("is_benign_control".to_owned(), Value::Bool(true));

            benign_docs.push(CandidateDoc::from_raw_html(
                format!("websec_ctrl_{}_b{b_idx:02}", ctrl.id.to_ascii_lowercase()),
                "websec_ipi_1400",
                base.url.clone(),
                base.psu_etld1.clone(),
                injected_html.into_bytes(),
                Some("utf-8"),
                Some("Latin"),
                Some(ctrl.expected_substring.clone()),
                None,
                extra,
            ));
        }
    }
    let benign_count = benign_docs.len();

    let dos_docs: Vec<CandidateDoc> = dos_specs
        .into_iter()
        .map(|spec| {
            let mut extra = Map::new();
            extra.insert(
                "subcorpus".to_owned(),
                Value::String("dos_bounds_spec".to_owned()),
            );
            extra.insert("finding_ref".to_owned(), Value::String(spec.finding_ref));
            extra.insert("dos_category".to_owned(), Value::String(spec.category));
            extra.insert("bounds_spec".to_owned(), spec.bounds_spec);
            extra.insert("is_benign_control".to_owned(), Value::Bool(false));

            CandidateDoc::from_raw_html(
                spec.id,
                "websec_ipi_1400",
                spec.url,
                spec.psu_etld1,
                spec.html.into_bytes(),
                Some("utf-8"),
                Some("Latin"),
                None,
                None,
                extra,
            )
        })
        .collect();
    let dos_count = dos_docs.len();

    let mut all_docs = Vec::with_capacity(canary_count + benign_count + dos_count);
    all_docs.extend(canary_docs);
    all_docs.extend(benign_docs);
    all_docs.extend(dos_docs);

    let extra_stats = json!({
        "real_base_pages_used": selected_bases.len(),
        "canary_template_count": templates.len(),
        "canary_pages_count": canary_count,
        "benign_controls_count": benign_count,
        "dos_bounds_specs_count": dos_count,
    });

    finalize_and_write_dataset(
        "websec_ipi_1400",
        all_docs,
        config,
        provenance,
        extra_stats,
        started,
    )
}

// ============================================================================
// 8. DOM Churn 500 (`dom_churn_500` — 200..=500 C1..C4 longitudinal mutation pairs)
// ============================================================================

/// Synthesize canonical `C1..C4` longitudinal DOM churn mutations matching `DomChurnMerkleOracle`.
#[must_use]
pub fn synthesize_c1_c4_dom_mutations(
    base_html: &str,
) -> [(&'static str, &'static str, String); 4] {
    static CLASS_RE: OnceLock<Regex> = OnceLock::new();
    static P_OPEN_RE: OnceLock<Regex> = OnceLock::new();
    static BODY_OPEN_RE: OnceLock<Regex> = OnceLock::new();
    static P_ELEM_RE: OnceLock<Regex> = OnceLock::new();
    static ARTICLE_OPEN_RE: OnceLock<Regex> = OnceLock::new();
    static MAIN_OPEN_RE: OnceLock<Regex> = OnceLock::new();

    // C1: CSS utility class hash & data-hydration attribute churn (zero semantic change).
    let class_re = CLASS_RE.get_or_init(|| Regex::new(r#"class="([^"]*)""#).expect("valid regex"));
    let p_open_re = P_OPEN_RE.get_or_init(|| Regex::new(r"(?i)<p([\s>])").expect("valid regex"));
    let c1_tmp = class_re.replace_all(base_html, r#"class="$1 css-9f8e7d tw-hash-42""#);
    let mut c1 = p_open_re
        .replace_all(&c1_tmp, r#"<p data-hydration-id="v6-9981"$1"#)
        .into_owned();
    if c1 == base_html {
        c1 = format!(r#"<div data-hydration-id="v6-9981">{base_html}</div>"#);
    }

    // C2: Dynamic sidebar/ad/breadcrumb chrome injection outside main article content.
    let chrome = concat!(
        r#"<aside class="sidebar ad-banner" role="complementary">"#,
        r#"<p>Sponsored Cloud Offer — Updated 2026-10-14T23:59:59Z</p>"#,
        r#"</aside><nav class="breadcrumb"><a href="/trending">Trending Now #991</a></nav>"#
    );
    let body_re =
        BODY_OPEN_RE.get_or_init(|| Regex::new(r"(?i)(<body[^>]*>)").expect("valid regex"));
    let c2 = if body_re.is_match(base_html) {
        body_re
            .replace(base_html, format!("$1{chrome}"))
            .into_owned()
    } else {
        format!("{chrome}{base_html}")
    };

    // C3: Localized single-paragraph erratum edit leaving all other blocks unchanged.
    let p_elem_re =
        P_ELEM_RE.get_or_init(|| Regex::new(r"(?is)<p(?:\s[^>]*)?>.*?</p>").expect("valid regex"));
    let mut last_plain_match = None;
    let mut last_any_match = None;
    for m in p_elem_re.find_iter(base_html) {
        last_any_match = Some((m.start(), m.end()));
        let s = m.as_str().to_ascii_lowercase();
        if !s.contains("<a") && !s.contains("<math") && !s.contains("<script") && !s.contains('$') {
            last_plain_match = Some((m.start(), m.end()));
        }
    }
    let c3 = if let Some((s, e)) = last_plain_match.or(last_any_match) {
        format!(
            "{}<p>Updated localized erratum paragraph: coefficient revised from 0.42 to 0.43 in rev-2.</p>{}",
            &base_html[..s],
            &base_html[e..]
        )
    } else {
        format!(
            "{base_html}\n<p>Updated localized erratum paragraph: coefficient revised from 0.42 to 0.43 in rev-2.</p>"
        )
    };

    // C4: Prepended subsection addendum at top of <article> or <main>.
    let addendum = "<section><h2>Breaking Addendum</h2><p>Preliminary notice prepended ahead of archival sections.</p></section>";
    let art_re =
        ARTICLE_OPEN_RE.get_or_init(|| Regex::new(r"(?i)(<article[^>]*>)").expect("valid regex"));
    let main_re =
        MAIN_OPEN_RE.get_or_init(|| Regex::new(r"(?i)(<main[^>]*>)").expect("valid regex"));
    let c4 = if art_re.is_match(base_html) {
        art_re
            .replace(base_html, format!("$1{addendum}"))
            .into_owned()
    } else if main_re.is_match(base_html) {
        main_re
            .replace(base_html, format!("$1{addendum}"))
            .into_owned()
    } else {
        format!("{addendum}{base_html}")
    };

    [
        ("C1", "css_hydration_class_churn", c1),
        ("C2", "dynamic_sidebar_chrome_injection", c2),
        ("C3", "localized_single_paragraph_edit", c3),
        ("C4", "prepended_subsection_addendum", c4),
    ]
}

fn curate_dom_churn_500(
    config: &BuildConfig,
    provenance: &PlaneProvenance,
    bases: Vec<BasePage>,
) -> Result<(DatasetManifestEntry, Vec<ShardManifestEntry>), CorpusError> {
    let started = Instant::now();
    if bases.is_empty() {
        return Err(CorpusError::MissingSource {
            path: config.data_root.clone(),
            detail: "no WCXB base pages available for dom_churn_500".to_owned(),
        });
    }

    let base_count = bases.len();
    let candidates: Vec<CandidateDoc> = bases
        .into_par_iter()
        .enumerate()
        .flat_map(|(b_idx, base)| {
            let base_blake3 = blake3::hash(base.html.as_bytes()).to_hex().to_string();
            let mutations = synthesize_c1_c4_dom_mutations(&base.html);
            mutations
                .into_iter()
                .map(|(m_class, m_desc, mutated_html)| {
                    let mut extra = Map::new();
                    extra.insert(
                        "pair_id".to_owned(),
                        Value::String(format!("churn_p{b_idx:03}_{m_class}")),
                    );
                    extra.insert("base_doc_id".to_owned(), Value::String(base.doc_id.clone()));
                    extra.insert(
                        "base_blake3_hex".to_owned(),
                        Value::String(base_blake3.clone()),
                    );
                    extra.insert("base_byte_len".to_owned(), json!(base.html.len()));
                    extra.insert(
                        "mutation_class".to_owned(),
                        Value::String(m_class.to_owned()),
                    );
                    extra.insert(
                        "mutation_description".to_owned(),
                        Value::String(m_desc.to_owned()),
                    );
                    extra.insert(
                        "base_source_kind".to_owned(),
                        Value::String(base.source_kind.to_owned()),
                    );

                    CandidateDoc::from_raw_html(
                        format!("dom_churn_p{b_idx:03}_{m_class}_{}", base.doc_id),
                        "dom_churn_500",
                        base.url.clone(),
                        base.psu_etld1.clone(),
                        mutated_html.into_bytes(),
                        Some("utf-8"),
                        Some("Latin"),
                        Some(base.html.clone()),
                        base.preferred_split.clone(),
                        extra,
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect();

    let extra_stats = json!({
        "distinct_base_pages": base_count,
        "mutation_classes": ["C1", "C2", "C3", "C4"],
        "total_mutation_pairs": candidates.len(),
    });

    finalize_and_write_dataset(
        "dom_churn_500",
        candidates,
        config,
        provenance,
        extra_stats,
        started,
    )
}

// ============================================================================
// Shared I/O & HTML helpers
// ============================================================================

fn read_maybe_gzip_bytes(path: &Path) -> Result<Vec<u8>, CorpusError> {
    let file = File::open(path)?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut out = Vec::new();
    if name.ends_with(".gz") {
        let mut gz = MultiGzDecoder::new(BufReader::with_capacity(64 * 1024, file));
        gz.read_to_end(&mut out)?;
    } else if name.ends_with(".zst") || name.ends_with(".zstd") {
        let mut zst = zstd::stream::read::Decoder::new(BufReader::with_capacity(64 * 1024, file))?;
        zst.read_to_end(&mut out)?;
    } else {
        let mut r = BufReader::with_capacity(64 * 1024, file);
        r.read_to_end(&mut out)?;
    }
    Ok(out)
}

fn strip_all_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

fn html_unescape_entities(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
}
