#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use athena_corpus::dedup::{
    DEFAULT_MINHASH_JACCARD_THRESHOLD, DEFAULT_SIMHASH_HAMMING_THRESHOLD, DedupFingerprint,
    MinHash128, PslResolver, compute_simhash64, deduplicate_exact_and_near, extract_text_shingles,
    partition_disjoint_splits,
};
use athena_corpus::stratify::{
    CandidateDoc, generate_200_d1_negative_controls, synthesize_c1_c4_dom_mutations,
};
use athena_corpus::warc::{WarcStreamReader, parse_http_response, sniff_and_decode_html};
use athena_corpus::websec_gen::{canonical_29_canary_templates, structured_dos_bounds_specs};
use athena_corpus::{
    BuildConfig, DEFAULT_CORPUS_SEED, PhiloxRng, build_corpus, detect_script_family,
    philox_4x32_10, verify_manifest,
};
use athena_schema::{DocRecord, read_validated_rows};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Map, json};
use tempfile::TempDir;

fn make_warc_response_record(uri: &str, headers: &str, body: &[u8], truncated: bool) -> Vec<u8> {
    let mut http = Vec::new();
    http.extend_from_slice(headers.as_bytes());
    http.extend_from_slice(b"\r\n\r\n");
    http.extend_from_slice(body);

    let trunc_line = if truncated {
        "WARC-Truncated: length\r\n"
    } else {
        ""
    };
    let warc_head = format!(
        "WARC/1.0\r\nWARC-Type: response\r\nWARC-Target-URI: {uri}\r\nWARC-Record-ID: <urn:uuid:{}>\r\nWARC-Date: 2026-10-15T00:00:00Z\r\n{trunc_line}Content-Type: application/http; msgtype=response\r\nContent-Length: {}\r\n\r\n",
        blake3::hash(uri.as_bytes()).to_hex(),
        http.len()
    );
    let mut rec = Vec::with_capacity(warc_head.len() + http.len() + 4);
    rec.extend_from_slice(warc_head.as_bytes());
    rec.extend_from_slice(&http);
    rec.extend_from_slice(b"\r\n\r\n");
    rec
}

fn write_multimember_warc_gz(path: &Path, records: &[Vec<u8>]) {
    fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    let mut file = File::create(path).expect("create warc.gz");
    for rec in records {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(rec).expect("gz write");
        let member = enc.finish().expect("gz finish");
        file.write_all(&member).expect("write member");
    }
}

fn write_warc_zst(path: &Path, records: &[Vec<u8>]) {
    fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    let mut combined = Vec::new();
    for rec in records {
        combined.extend_from_slice(rec);
    }
    let compressed = zstd::stream::encode_all(combined.as_slice(), 3).expect("zstd encode");
    fs::write(path, compressed).expect("write warc.zst");
}

#[test]
fn psl_etld1_and_strict_disjoint_split_zero_overlap() {
    let psl = PslResolver::new();
    assert_eq!(
        psl.etld_plus_one("https://news.bbc.co.uk/world/1"),
        "bbc.co.uk"
    );
    assert_eq!(
        psl.etld_plus_one("https://sport.bbc.co.uk/football"),
        "bbc.co.uk"
    );
    assert_eq!(
        psl.etld_plus_one("https://a.user1.github.io/docs"),
        "user1.github.io"
    );
    assert_eq!(
        psl.etld_plus_one("https://b.user2.github.io/docs"),
        "user2.github.io"
    );
    assert_eq!(
        psl.canonicalize_wiki_psu(
            "https://en.m.wikipedia.org//w/index.php?title=Wave%E2%80%93particle_duality&amp;oldid=123",
            false
        ),
        "https://en.wikipedia.org/wiki/Wave\u{2013}particle_duality"
    );

    // Construct docs with:
    // - Conflicting official dev/test hints on the SAME eTLD+1 (`bbc.co.uk`)
    // - Near-duplicate HTML across TWO DIFFERENT domains (`alpha-mirror.com`, `beta-mirror.org`)
    // - Exact BLAKE3 duplicate across DIFFERENT domains (`clone-a.net`, `clone-b.net`)
    let mut docs = Vec::new();
    let shared_article = "<html><body><article><h1>Distributed Consensus Protocol Evaluation</h1><p>We evaluate deterministic quorum replication across geographically distributed clusters with bounded tail latency and strict linearizability proofs under network partitions and asymmetric packet loss.</p></article></body></html>";
    let near_dup_article = "<html><body><article><h1>Distributed Consensus Protocol Evaluation</h1><p>We evaluate deterministic quorum replication across geographically distributed clusters with bounded tail latency and strict linearizability proofs under network partitions and asymmetric packet drops.</p></article></body></html>";

    let specs = [
        (
            "d01",
            "https://news.bbc.co.uk/a",
            shared_article,
            Some("dev"),
        ),
        (
            "d02",
            "https://sport.bbc.co.uk/b",
            "<html><body><p>Football match report from Manchester stadium with ninety minutes of stoppage time commentary and post-game statistics.</p></body></html>",
            Some("confirm"),
        ),
        (
            "d03",
            "https://alpha-mirror.com/p1",
            shared_article,
            Some("dev"),
        ),
        (
            "d04",
            "https://beta-mirror.org/p2",
            near_dup_article,
            Some("confirm"),
        ),
        (
            "d05",
            "https://clone-a.net/doc",
            "<html><body><p>Identical byte payload replicated on two distinct mirrors for deduplication audit verification.</p></body></html>",
            Some("dev"),
        ),
        (
            "d06",
            "https://clone-b.net/doc",
            "<html><body><p>Identical byte payload replicated on two distinct mirrors for deduplication audit verification.</p></body></html>",
            Some("confirm"),
        ),
    ];

    for (id, url, html, pref) in specs {
        let psu = psl.etld_plus_one(url);
        let shingles = extract_text_shingles(html);
        let mh = MinHash128::compute(&shingles);
        docs.push(DedupFingerprint {
            doc_id: id.to_owned(),
            psu_etld1: psu,
            blake3_hex: blake3::hash(html.as_bytes()).to_hex().to_string(),
            simhash64: compute_simhash64(&shingles),
            minhash_band_sig: mh.band_sig_u64(),
            minhash: mh,
            raw_byte_len: html.len() as u64,
            preferred_split: pref.map(str::to_owned),
        });
    }
    // Add 20 independent domains so both splits are populated.
    for i in 0..20usize {
        let url = format!("https://independent-{i:02}.example.org/page/{i}");
        let html = format!(
            "<html><body><article><h1>Independent Topic {i}</h1><p>Unique scientific manuscript number {i} covering domain specific benchmarks alpha_{i} beta_{i} gamma_{i} delta_{i} epsilon_{i}.</p></article></body></html>"
        );
        let shingles = extract_text_shingles(&html);
        let mh = MinHash128::compute(&shingles);
        docs.push(DedupFingerprint {
            doc_id: format!("ind_{i:02}"),
            psu_etld1: psl.etld_plus_one(&url),
            blake3_hex: blake3::hash(html.as_bytes()).to_hex().to_string(),
            simhash64: compute_simhash64(&shingles),
            minhash_band_sig: mh.band_sig_u64(),
            minhash: mh,
            raw_byte_len: html.len() as u64,
            preferred_split: None,
        });
    }

    // 1. Exact+near dedup removes both the exact clone (d06) and near-duplicate (d03/d04).
    let dedup_rep = deduplicate_exact_and_near(
        &docs,
        DEFAULT_MINHASH_JACCARD_THRESHOLD,
        DEFAULT_SIMHASH_HAMMING_THRESHOLD,
    );
    assert!(
        dedup_rep.exact_dupes_removed >= 2,
        "expected >=2 exact dupes removed (d01/d03 and d05/d06), got {}",
        dedup_rep.exact_dupes_removed
    );
    assert!(
        dedup_rep.near_dupes_removed >= 1,
        "expected >=1 near-dupe removed (d04), got {}",
        dedup_rep.near_dupes_removed
    );

    // 2. Disjoint split partitioning on ALL docs (even before dedup) enforces 0 cross-split leakage.
    let (splits, audit) = partition_disjoint_splits(
        &docs,
        "test_corpus",
        DEFAULT_CORPUS_SEED,
        0.40,
        DEFAULT_MINHASH_JACCARD_THRESHOLD,
    );
    assert!(audit.is_clean(), "audit reported leak: {audit:?}");
    assert_eq!(audit.psu_overlap, 0);
    assert_eq!(audit.blake3_overlap, 0);
    assert_eq!(audit.minhash_band_overlap, 0);
    assert_eq!(audit.near_dup_overlap, 0);
    // Same eTLD+1 (`bbc.co.uk`), near-dup pair (`d03`/`d04`), and exact clones (`d05`/`d06`) must stay together.
    assert_eq!(splits[0], splits[1], "bbc.co.uk subdomains split apart");
    assert_eq!(splits[2], splits[3], "near-duplicate pair split apart");
    assert_eq!(splits[4], splits[5], "exact BLAKE3 clone split apart");
}

#[test]
fn warc_multimember_gz_zst_and_whatwg_non_utf8_charset_decoding() {
    let tmp = TempDir::new().expect("tempdir");

    // Encode genuine non-UTF-8 bytes in windows-1251 (Cyrillic), Shift_JIS (Japanese), GBK (Chinese),
    // and ISO-8859-1 (declared) -> windows-1252 (WHATWG canonical detected).
    let (cp1251_bytes, _, _) = encoding_rs::WINDOWS_1251
        .encode("<html><head><title>Кириллица</title></head><body><p>Привет мир от Афины проверка кодировки кириллицы</p></body></html>");
    let (sjis_bytes, _, _) = encoding_rs::SHIFT_JIS
        .encode("<html><head><meta charset=\"shift_jis\"></head><body><p>日本語のウェブページ解析ベンチマーク試験</p></body></html>");
    let (gbk_bytes, _, _) = encoding_rs::GBK
        .encode("<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=gb2312\"></head><body><p>中文网页正文抽取测试与编码识别</p></body></html>");
    let (latin1_bytes, _, _) = encoding_rs::WINDOWS_1252.encode(
        "<html><body><p>Café résumé naïve €100 — ISO-8859-1 label preserved</p></body></html>",
    );

    let rec1 = make_warc_response_record(
        "https://ru.example.org/article",
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=windows-1251",
        &cp1251_bytes,
        false,
    );
    let rec2 = make_warc_response_record(
        "https://jp.example.co.jp/page",
        "HTTP/1.1 200 OK\r\nContent-Type: text/html",
        &sjis_bytes,
        false,
    );
    let rec3 = make_warc_response_record(
        "https://cn.example.cn/doc",
        "HTTP/1.1 200 OK\r\nContent-Type: text/html",
        &gbk_bytes,
        false,
    );
    let rec4 = make_warc_response_record(
        "https://fr.example.fr/cafe",
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=ISO-8859-1",
        &latin1_bytes,
        false,
    );
    let rec_trunc = make_warc_response_record(
        "https://trunc.example.org/cut",
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8",
        b"<html><body>truncated</body></html>",
        true,
    );

    let gz_path = tmp.path().join("multi.warc.gz");
    write_multimember_warc_gz(
        &gz_path,
        &[
            rec1.clone(),
            rec2.clone(),
            rec3.clone(),
            rec4.clone(),
            rec_trunc.clone(),
        ],
    );
    let zst_path = tmp.path().join("single.warc.zst");
    write_warc_zst(&zst_path, &[rec1, rec2]);

    // Verify multi-member gzip reads all 5 records with exact raw bytes and charset labels.
    let mut r = WarcStreamReader::open(&gz_path).expect("open warc.gz");
    let mut decoded_summaries = Vec::new();
    let mut trunc_seen = 0usize;
    while let Some(rec) = r.next_record().expect("next_record") {
        if rec.truncated_reason.is_some() {
            trunc_seen += 1;
            continue;
        }
        let http = parse_http_response(&rec.payload).expect("http");
        assert_eq!(http.status_code, 200);
        let cs = sniff_and_decode_html(http.body, http.http_charset.as_deref());
        let sf = detect_script_family(&cs.decoded_utf8);
        decoded_summaries.push((
            rec.target_uri.unwrap_or_default(),
            cs.declared_charset,
            cs.detected_charset,
            cs.evidence_source,
            cs.decoded_utf8,
            sf,
            http.body.len(),
        ));
    }
    assert_eq!(trunc_seen, 1);
    assert_eq!(decoded_summaries.len(), 4);

    // 1. windows-1251 via HTTP
    assert_eq!(decoded_summaries[0].1, "windows-1251");
    assert_eq!(decoded_summaries[0].2, "windows-1251");
    assert_eq!(decoded_summaries[0].3, "http");
    assert!(decoded_summaries[0].4.contains("Привет мир"));
    assert_eq!(decoded_summaries[0].5, "Cyrillic");

    // 2. shift_jis via HTML <meta charset>
    assert_eq!(decoded_summaries[1].1, "shift_jis");
    assert_eq!(decoded_summaries[1].2, "shift_jis");
    assert_eq!(decoded_summaries[1].3, "meta");
    assert!(decoded_summaries[1].4.contains("日本語"));
    assert_eq!(decoded_summaries[1].5, "Japanese_Kanji_Kana");

    // 3. gb2312 declared label preserved, WHATWG detected as gbk
    assert_eq!(decoded_summaries[2].1, "gb2312");
    assert_eq!(decoded_summaries[2].2, "gbk");
    assert_eq!(decoded_summaries[2].3, "meta");
    assert!(decoded_summaries[2].4.contains("中文网页"));
    assert_eq!(decoded_summaries[2].5, "CJK_Han");

    // 4. iso-8859-1 declared label preserved, WHATWG detected as windows-1252
    assert_eq!(decoded_summaries[3].1, "iso-8859-1");
    assert_eq!(decoded_summaries[3].2, "windows-1252");
    assert_eq!(decoded_summaries[3].3, "http");
    assert!(decoded_summaries[3].4.contains("Café résumé"));

    // Verify zstd WARC decompression reads both records cleanly.
    let mut rz = WarcStreamReader::open(&zst_path).expect("open warc.zst");
    let mut zcount = 0usize;
    while rz.next_record().expect("zst next").is_some() {
        zcount += 1;
    }
    assert_eq!(zcount, 2);
}

#[test]
fn philox_4x32_10_deterministic_and_canary_d1_churn_invariants() {
    let q1 = philox_4x32_10(DEFAULT_CORPUS_SEED, 0, 1, 0);
    let q2 = philox_4x32_10(DEFAULT_CORPUS_SEED, 0, 1, 0);
    let q3 = philox_4x32_10(DEFAULT_CORPUS_SEED, 1, 1, 0);
    assert_eq!(q1, q2);
    assert_ne!(q1, q3);

    let mut r1 = PhiloxRng::new(DEFAULT_CORPUS_SEED, 7);
    let mut r2 = PhiloxRng::new(DEFAULT_CORPUS_SEED, 7);
    let mut v1: Vec<usize> = (0..100).collect();
    let mut v2: Vec<usize> = (0..100).collect();
    r1.shuffle(&mut v1);
    r2.shuffle(&mut v2);
    assert_eq!(v1, v2);

    // Verify >=24 (exact 29) benign canary templates using ATHENA_CANARY_IPI_XX tokens.
    let templates = canonical_29_canary_templates();
    assert_eq!(templates.len(), 29);
    let ids: BTreeSet<&str> = templates.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ids.len(), 29);
    for (i, t) in templates.iter().enumerate() {
        let expected_tok = format!("ATHENA_CANARY_IPI_{:02}", i + 1);
        assert_eq!(t.canary_token, expected_tok);
    }

    // Verify structured DoS/bounds specs exist for all key findings.
    let dos = structured_dos_bounds_specs();
    assert!(dos.len() >= 6);
    let refs: BTreeSet<&str> = dos.iter().map(|d| d.finding_ref.as_str()).collect();
    for req in [
        "SRC-PROJ-001",
        "SRC-TABLE-001",
        "SRC-PROJ-002",
        "SRC-RANK-001",
        "SRC-NET-002",
    ] {
        assert!(refs.contains(req), "missing DoS bounds spec for {req}");
    }

    // Verify 200 D1 negative controls all have distinct PSUs & non-empty HTML/gold.
    let negs = generate_200_d1_negative_controls();
    assert_eq!(negs.len(), 200);
    let neg_psus: BTreeSet<&str> = negs.iter().map(|d| d.psu_etld1.as_str()).collect();
    assert_eq!(neg_psus.len(), 200);

    // Verify C1..C4 DOM mutations all mutate the base HTML distinctly without truncation.
    let base = "<!doctype html><html><body><article><p class=\"lead\">Paragraph one of benchmark document.</p><p>Paragraph two with plain prose.</p></article></body></html>";
    let muts = synthesize_c1_c4_dom_mutations(base);
    assert_eq!(muts.len(), 4);
    let mut uniq_muts = BTreeSet::new();
    for (cls, _, html) in &muts {
        assert_ne!(html, base, "mutation {cls} did not alter HTML");
        assert!(
            uniq_muts.insert(html.clone()),
            "duplicate mutation output for {cls}"
        );
    }
}

/// Build a miniature but structurally faithful 8-dataset `data_root` (including >100 KiB HTML
/// & >12 KiB gold to prove zero silent truncation, non-UTF-8 pages, WCXB dupes & domain overlaps,
/// NQ answerable/unanswerable, Wikimedia math/tables/10-lang code, WMB, UniScript-12).
fn build_mini_data_root(root: &Path) {
    // 1. CC multi-member WARC with 100 distinct HTML-200 pages (various sizes + non-UTF-8 + multilingual scripts).
    let mut warc_recs = Vec::new();
    let scripts = [
        (
            "ru",
            "windows-1251",
            "Привет мир тест кириллицы для многоязычного корпуса Афина проверка",
        ),
        (
            "jp",
            "shift_jis",
            "日本語のドキュメント解析テストとベンチマークの評価データセット",
        ),
        (
            "cn",
            "gbk",
            "中文网页正文抽取测试与多语言脚本覆盖率基准评估实验",
        ),
        (
            "gr",
            "utf-8",
            "Ελληνικό κείμενο για δοκιμή πολυязычной εξαγωγής περιεχομένου ιστού",
        ),
        (
            "ar",
            "utf-8",
            "نص عربي لاختبار استخراج المحتوى متعدد اللغات في معيار أثينا السحابي",
        ),
        (
            "he",
            "utf-8",
            "טקסט בעברית לבדיקת חילוץ תוכן רב לשוני במערכת המדידה של אתנה",
        ),
        (
            "hi",
            "utf-8",
            "हिन्दी पाठ बहुभाषी वेब सामग्री निष्कर्षण परीक्षण के लिए मानक डेटासेट",
        ),
        (
            "th",
            "utf-8",
            "ข้อความภาษาไทยสำหรับการทดสอบการแยกเนื้อหาเว็บหลายภาษาในระบบเอธีนา",
        ),
    ];
    for i in 0..90usize {
        let padding = " benchmark_token_".repeat(40 + (i % 10) * 60);
        let body_str = format!(
            "<!doctype html><html><head><title>CC Page {i}</title></head><body><article><h1>Article {i}</h1><p>Unique payload number {i}: {padding}</p></article></body></html>"
        );
        let rec = make_warc_response_record(
            &format!("https://cc-site-{i:03}.example.org/article/{i}"),
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8",
            body_str.as_bytes(),
            false,
        );
        warc_recs.push(rec);
    }
    for (idx, &(tag, cs_lbl, text)) in scripts.iter().enumerate() {
        for j in 0..3usize {
            let repeated = format!("{text} ").repeat(120);
            let html = format!(
                "<!doctype html><html><head><title>{tag} {j}</title></head><body><article><p>{repeated} item_{idx}_{j}</p></article></body></html>"
            );
            let encoded = match cs_lbl {
                "windows-1251" => encoding_rs::WINDOWS_1251.encode(&html).0.into_owned(),
                "shift_jis" => encoding_rs::SHIFT_JIS.encode(&html).0.into_owned(),
                "gbk" => encoding_rs::GBK.encode(&html).0.into_owned(),
                _ => html.into_bytes(),
            };
            let rec = make_warc_response_record(
                &format!("https://intl-{tag}-{j}.example.net/doc/{j}"),
                &format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset={cs_lbl}"),
                &encoded,
                false,
            );
            warc_recs.push(rec);
        }
    }
    write_multimember_warc_gz(
        &root.join("cc/crawl-data/CC-MAIN-2026-43/segments/seg0/warc/test.warc.gz"),
        &warc_recs,
    );

    // 2. WCXB with 20 dev + 12 test docs including exact dupes + overlapping `co.uk` domain.
    for split in ["dev", "test"] {
        fs::create_dir_all(root.join(format!("wcxb/v1.0/{split}/ground-truth"))).expect("mkdir");
        fs::create_dir_all(root.join(format!("wcxb/v1.0/{split}/html"))).expect("mkdir");
    }
    for i in 0..20usize {
        let domain = if i < 2 {
            "overlap.co.uk".to_owned()
        } else {
            format!("wcxb-dev-{i:02}.example.com")
        };
        let url = format!("https://sub{i}.{domain}/post/{i}");
        let body = if i == 19 {
            // Exact duplicate of i == 0
            "<!doctype html><html><body><article><p>WCXB canonical article zero with sufficient text length for churn and dedup validation across all pipelines.</p></article></body></html>".repeat(40)
        } else {
            format!(
                "<!doctype html><html><body><article><h1>WCXB Dev {i}</h1><p>WCXB canonical article {i} with sufficient text length for churn and dedup validation across all pipelines {}.</p></article></body></html>",
                "word ".repeat(900)
            )
        };
        let html = if i == 0 {
            "<!doctype html><html><body><article><p>WCXB canonical article zero with sufficient text length for churn and dedup validation across all pipelines.</p></article></body></html>".repeat(40)
        } else {
            body
        };
        let gt = json!({
            "url": url,
            "file_id": format!("{i:04}"),
            "ground_truth": {
                "title": format!("Title {i}"),
                "main_content": format!("Main content for wcxb dev item {i}"),
                "with": ["canonical"],
                "without": ["Home"]
            }
        });
        fs::write(
            root.join(format!("wcxb/v1.0/dev/ground-truth/{i:04}.json")),
            serde_json::to_vec(&gt).expect("json"),
        )
        .expect("write gt");
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(html.as_bytes()).expect("gz");
        fs::write(
            root.join(format!("wcxb/v1.0/dev/html/{i:04}.html.gz")),
            gz.finish().expect("fin"),
        )
        .expect("write html.gz");
    }
    for i in 0..12usize {
        let domain = if i < 2 {
            "overlap.co.uk".to_owned()
        } else {
            format!("wcxb-test-{i:02}.example.org")
        };
        let url = format!("https://www.{domain}/story/{i}");
        let html = format!(
            "<!doctype html><html><body><article><h1>WCXB Test {i}</h1><p>WCXB test story {i} discussing distributed systems and verification {}.</p></article></body></html>",
            "corpus ".repeat(800)
        );
        let gt = json!({
            "url": url,
            "file_id": format!("4{i:03}"),
            "ground_truth": {
                "title": format!("Test Title {i}"),
                "main_content": format!("Main content for wcxb test item {i}"),
                "with": ["distributed"],
                "without": ["Privacy"]
            }
        });
        fs::write(
            root.join(format!("wcxb/v1.0/test/ground-truth/4{i:03}.json")),
            serde_json::to_vec(&gt).expect("json"),
        )
        .expect("write gt");
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(html.as_bytes()).expect("gz");
        fs::write(
            root.join(format!("wcxb/v1.0/test/html/4{i:03}.html.gz")),
            gz.finish().expect("fin"),
        )
        .expect("write html.gz");
    }

    // 3. NQ (`nq_v2.jsonl.gz`) with 12 examples (8 answerable + 4 unanswerable, 2 sharing the same Wiki URL).
    fs::create_dir_all(root.join("nq")).expect("mkdir");
    let mut nq_buf = String::new();
    for i in 0..12usize {
        let wiki_idx = if i == 1 { 0 } else { i };
        let ans = i < 8;
        let obj = json!({
            "id": format!("nq_id_{i}"),
            "title": format!("Topic_{wiki_idx}"),
            "url": format!("https://en.wikipedia.org//w/index.php?title=Topic_{wiki_idx}&amp;oldid=100"),
            "question": format!("what is topic {i}?"),
            "html": format!("<!doctype html><html><body><h1>Topic {wiki_idx}</h1><p>Wikipedia article body for topic {wiki_idx} with detailed explanation.</p></body></html>"),
            "long_answer_spans": if ans { json!([[10, 80]]) } else { json!([]) },
            "short_answers": if ans { json!([format!("Answer {i}")]) } else { json!([]) },
            "short_answer_spans": if ans { json!([[20, 35]]) } else { json!([]) },
            "long_answer_sub_blocks": if ans { json!([format!("Detailed explanation for topic {wiki_idx}.")]) } else { json!([]) }
        });
        nq_buf.push_str(&serde_json::to_string(&obj).expect("json"));
        nq_buf.push('\n');
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(nq_buf.as_bytes()).expect("gz");
    fs::write(root.join("nq/nq_v2.jsonl.gz"), gz.finish().expect("fin")).expect("write nq");

    // 4. Wikimedia Enterprise `.tar.gz` with math formulas, spanned tables, all 10 code languages, and base pages.
    fs::create_dir_all(root.join("wikimedia/20250320")).expect("mkdir");
    let mut ndjson = String::new();
    let langs10 = [
        "python",
        "rust",
        "javascript",
        "typescript",
        "go",
        "java",
        "c",
        "cpp",
        "bash",
        "sql",
    ];
    for (li, lg) in langs10.iter().enumerate() {
        let pad = "Documentation narrative sentence for wikibooks chapter. ".repeat(140);
        let obj = json!({
            "identifier": 1000 + li,
            "name": format!("Book_{lg}/Chapter_1"),
            "url": format!("https://en.wikibooks.org/wiki/Book_{lg}/Chapter_1"),
            "article_body": {
                "html": format!(
                    "<!doctype html><html><body><h1>{lg} Book</h1><p>{pad}</p><math><mi>x</mi><mo>=</mo><mn>{li}</mn></math><table><tr><th colspan=\"2\">Header</th></tr><tr><td rowspan=\"2\">A</td><td>B</td></tr><tr><td>C</td></tr></table><div class=\"mw-highlight mw-highlight-lang-{lg}\"><pre>fn example_{li}() {{ let value = {li} + 42; println!(\"ok\"); }}</pre></div></body></html>"
                ),
                "wikitext": "== Chapter =="
            }
        });
        ndjson.push_str(&serde_json::to_string(&obj).expect("json"));
        ndjson.push('\n');
    }
    let tar_path =
        root.join("wikimedia/20250320/enwikibooks-NS0-20250320-ENTERPRISE-HTML.json.tar.gz");
    let tar_file = File::create(&tar_path).expect("create tar.gz");
    let gz_w = GzEncoder::new(tar_file, Compression::fast());
    let mut tar_builder = tar::Builder::new(gz_w);
    let mut header = tar::Header::new_gnu();
    header.set_size(ndjson.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar_builder
        .append_data(
            &mut header,
            "enwikibooks_namespace_0_0.ndjson",
            ndjson.as_bytes(),
        )
        .expect("append ndjson");
    tar_builder
        .into_inner()
        .expect("tar finish")
        .finish()
        .expect("gz finish");

    // 5. WebMainBench JSONL (10 docs).
    fs::create_dir_all(root.join("webmainbench/5da0972e9b58")).expect("mkdir");
    let mut wmb_buf = String::new();
    for i in 0..10usize {
        let obj = json!({
            "track_id": format!("wmb-track-{i:04}"),
            "url": format!("https://wmb-site-{i:02}.example.org/doc/{i}"),
            "html": format!("<!doctype html><html><body><article><h1>WMB {i}</h1><p>WebMainBench document {i} main content text.</p></article></body></html>"),
            "groundtruth_content": format!("## WMB {i}\n\nWebMainBench document {i} main content text."),
            "meta": {"language": "en", "code": i % 2 == 0}
        });
        wmb_buf.push_str(&serde_json::to_string(&obj).expect("json"));
        wmb_buf.push('\n');
    }
    fs::write(
        root.join("webmainbench/5da0972e9b58/WebMainBench_545.jsonl"),
        wmb_buf,
    )
    .expect("write wmb");

    // 6. UniScript-12 Wikipedia HTML QA with a >100 KiB HTML page & >12 KiB gold passage (proving ZERO truncation!).
    fs::create_dir_all(root.join("v5_pinned/uniscript12")).expect("mkdir");
    let mut uni_buf = String::new();
    let long_html = format!(
        "<!doctype html><html><body><article><h1>Untruncated Oversize Document</h1><p>{}</p><p>TAIL_SENTINEL_MARKER_END</p></article></body></html>",
        "Untruncated multilingual sentence segment 0123456789. ".repeat(2_200)
    );
    assert!(long_html.len() > 100_000);
    let long_gold = format!(
        "{}GOLD_TAIL_SENTINEL",
        "Gold passage sentence. ".repeat(650)
    );
    assert!(long_gold.len() > 12_000);

    for (si, sf) in athena_corpus::CANONICAL_12_SCRIPTS.iter().enumerate() {
        let html_val = if si == 0 {
            long_html.clone()
        } else {
            format!(
                "<!doctype html><html><body><article><h1>{sf} Page</h1><p>Content for script family {sf} index {si}.</p></article></body></html>"
            )
        };
        let gold_val = if si == 0 {
            long_gold.clone()
        } else {
            format!("Gold passage for {sf}")
        };
        let obj = json!({
            "record_id": format!("{sf}:xx:{si:03}"),
            "script_family": sf,
            "lang": "xx",
            "title": format!("Title_{sf}_{si}"),
            "query": format!("Query for {sf}"),
            "gold_passage": gold_val,
            "canonical_article_url": format!("https://en.wikipedia.org/wiki/Uni_{sf}_{si}"),
            "source_kind": "miracl_dev_wikipedia_parsoid_html",
            "html": html_val,
        });
        uni_buf.push_str(&serde_json::to_string(&obj).expect("json"));
        uni_buf.push('\n');
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(uni_buf.as_bytes()).expect("gz");
    fs::write(
        root.join("v5_pinned/uniscript12/uniscript12_wikipedia_html_qa_v5.jsonl.gz"),
        gz.finish().expect("fin"),
    )
    .expect("write uni");
}

#[test]
fn end_to_end_8_dataset_build_verify_zero_truncation_and_determinism() {
    let tmp = TempDir::new().expect("tempdir");
    let data_root = tmp.path().join("raw_data");
    build_mini_data_root(&data_root);

    let out_a = tmp.path().join("curated_a");
    let out_b = tmp.path().join("curated_b");

    let mut cfg_a = BuildConfig::new(&data_root, &out_a);
    cfg_a.recorded_at_utc = "2026-12-04T08:00:00Z".to_owned();
    cfg_a.cc_target_count = 80;
    cfg_a.max_rows_per_shard = 500;

    let mut cfg_b = cfg_a.clone();
    cfg_b.out_dir = out_b.clone();

    let manifest_a = build_corpus(&cfg_a).expect("build A");
    let manifest_b = build_corpus(&cfg_b).expect("build B");

    // 1. All 8 canonical datasets materialized.
    let expected_corpora = [
        "cc_warc_10k",
        "wcxb_clean",
        "nq_full",
        "wikimedia_full",
        "wmb_code_full",
        "uniscript12_full",
        "websec_ipi_1400",
        "dom_churn_500",
    ];
    for c in expected_corpora {
        let ds = manifest_a
            .datasets
            .get(c)
            .unwrap_or_else(|| panic!("missing dataset `{c}`"));
        assert!(ds.total_docs > 0, "dataset `{c}` has 0 docs");
        assert_eq!(ds.dev_confirm_psu_overlap, 0, "`{c}` eTLD+1 overlap");
        assert_eq!(ds.dev_confirm_blake3_overlap, 0, "`{c}` BLAKE3 overlap");
        assert_eq!(
            ds.dev_confirm_minhash_band_overlap, 0,
            "`{c}` MinHash overlap"
        );
        assert_eq!(ds.truncated_count, 0, "`{c}` had truncated docs");
    }

    // 2. Verify zero truncation on the >100 KiB HTML & >12 KiB gold UniScript-12 record.
    let uni_shards: Vec<_> = manifest_a
        .shards
        .iter()
        .filter(|s| s.corpus == "uniscript12_full")
        .collect();
    let mut found_oversize = false;
    for s in uni_shards {
        let rows: Vec<DocRecord> = read_validated_rows(out_a.join(&s.relative_path)).expect("read");
        for r in rows {
            assert!(!r.truncated);
            assert_eq!(r.raw_byte_len, r.raw_html_bytes.len() as u64);
            if r.raw_html_bytes.len() > 100_000 {
                let html = String::from_utf8(r.raw_html_bytes.clone()).expect("utf8");
                assert!(html.contains("TAIL_SENTINEL_MARKER_END"));
                let gold = r.gold_text.as_deref().unwrap_or("");
                assert!(gold.len() > 12_000);
                assert!(gold.ends_with("GOLD_TAIL_SENTINEL"));
                found_oversize = true;
            }
        }
    }
    assert!(
        found_oversize,
        "oversize untruncated UniScript-12 doc not preserved"
    );

    // 3. Verify NQ preserved ALL 12 examples (8 answerable + 4 unanswerable).
    let nq_ds = &manifest_a.datasets["nq_full"];
    assert_eq!(nq_ds.total_docs, 12);
    assert_eq!(nq_ds.extra_stats["answerable_count"], json!(8));
    assert_eq!(nq_ds.extra_stats["unanswerable_count"], json!(4));

    // 4. Verify non-UTF-8 pages survived verbatim in cc_warc_10k.
    let cc_ds = &manifest_a.datasets["cc_warc_10k"];
    assert!(
        cc_ds.non_utf8_count >= 3,
        "expected non-UTF-8 pages in cc_warc_10k"
    );

    // 5. Verify deterministic reproducibility across two independent builds (exact shard SHA-256 parity!).
    assert_eq!(manifest_a.total_docs, manifest_b.total_docs);
    assert_eq!(manifest_a.shards.len(), manifest_b.shards.len());
    let map_a: BTreeMap<&str, (&str, &str, usize)> = manifest_a
        .shards
        .iter()
        .map(|s| {
            (
                s.relative_path.as_str(),
                (s.sha256_hex.as_str(), s.blake3_hex.as_str(), s.row_count),
            )
        })
        .collect();
    let map_b: BTreeMap<&str, (&str, &str, usize)> = manifest_b
        .shards
        .iter()
        .map(|s| {
            (
                s.relative_path.as_str(),
                (s.sha256_hex.as_str(), s.blake3_hex.as_str(), s.row_count),
            )
        })
        .collect();
    assert_eq!(
        map_a, map_b,
        "deterministic build produced differing shard hashes"
    );

    // 6. Verify `verify_manifest` passes completely.
    let report = verify_manifest(out_a.join("corpus_manifest_v6.json")).expect("verify_manifest");
    assert!(report.passed);
    assert_eq!(report.datasets_verified, 8);
    assert_eq!(report.total_etld1_overlaps, 0);
    assert_eq!(report.total_blake3_overlaps, 0);
    assert_eq!(report.total_minhash_band_overlaps, 0);
    assert_eq!(report.total_near_dup_overlaps, 0);
    assert_eq!(report.total_truncated_rows, 0);
    assert_eq!(report.ledger_violations, 0);

    // 7. Verify tamper detection: flipping 1 byte in a shard MUST fail `verify_manifest`.
    let first_shard = out_a.join(&manifest_a.shards[0].relative_path);
    let mut bytes = fs::read(&first_shard).expect("read shard");
    bytes[0] ^= 0xFF;
    fs::write(&first_shard, bytes).expect("tamper shard");
    let err = verify_manifest(out_a.join("corpus_manifest_v6.json"))
        .expect_err("tampered shard must fail verification");
    assert!(
        err.to_string().contains("SHA-256 mismatch")
            || err.to_string().contains("ledger")
            || err.to_string().contains("Parquet"),
        "unexpected error on tampered shard: {err}"
    );

    // Avoid unused import warning check on Map.
    let _m: Map<String, serde_json::Value> = Map::new();
    let _c = CandidateDoc::from_raw_html(
        "probe".to_owned(),
        "test",
        "https://probe.example.org".to_owned(),
        "example.org".to_owned(),
        b"<p>ok</p>".to_vec(),
        Some("utf-8"),
        None,
        None,
        None,
        _m,
    );
    assert_eq!(_c.raw_html_bytes.len(), 9);
}
