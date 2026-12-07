use athena_core::config::ProjectionOptions;
use athena_core::parser::decode_html_whatwg;
use athena_core::projection::{project_html, project_html_scraper};
use athena_core::toon::to_toon_string;
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::time::Instant;
use url::Url;

fn read_docs(path: &str) -> Vec<(String, Option<String>, Vec<u8>)> {
    let f = File::open(path).expect("open jsonl");
    let reader = BufReader::new(f);
    let mut docs = Vec::new();
    for line in reader.lines() {
        let line = line.expect("line");
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(&line).expect("json");
        let url = v["url"]
            .as_str()
            .unwrap_or("https://example.com/")
            .to_owned();
        let charset = v["declared_charset"].as_str().map(str::to_owned);
        let hex = v["html_hex"].as_str().unwrap_or("");
        let mut bytes = Vec::with_capacity(hex.len() / 2);
        let hb = hex.as_bytes();
        let mut i = 0;
        while i + 1 < hb.len() {
            let hi = (hb[i] as char).to_digit(16).unwrap_or(0) as u8;
            let lo = (hb[i + 1] as char).to_digit(16).unwrap_or(0) as u8;
            bytes.push((hi << 4) | lo);
            i += 2;
        }
        docs.push((url, charset, bytes));
    }
    docs
}

fn percentile_ms(sorted_ns: &[u128], p: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_ns.len() - 1) as f64) * p).round() as usize;
    sorted_ns[idx.min(sorted_ns.len() - 1)] as f64 / 1_000_000.0
}

fn main() {
    let wcxb_path = env::args()
        .nth(1)
        .unwrap_or_else(|| "/tmp/wcxb_199.jsonl".to_owned());
    let websec_path = env::args().nth(2);

    let raw_docs = read_docs(&wcxb_path);
    println!("Loaded {} docs from {}", raw_docs.len(), wcxb_path);

    let decoded_docs: Vec<(Url, String)> = raw_docs
        .iter()
        .map(|(u, cs, raw)| {
            let url = Url::parse(u).unwrap_or_else(|_| Url::parse("https://example.com/").unwrap());
            let dec = decode_html_whatwg(raw, None, cs.as_deref());
            (url, dec.text)
        })
        .collect();

    let mut opts = ProjectionOptions::default();
    opts.budget.max_html_bytes = 16 * 1024 * 1024;
    opts.budget.max_text_bytes = 16 * 1024 * 1024;
    opts.budget.max_nodes = 1_000_000;
    opts.budget.max_parser_nodes = 1_000_000;
    opts.max_output_bytes = 16 * 1024 * 1024;

    // Parity & oracle verification across all docs
    let mut parity_mismatches = 0usize;
    let mut slab_ok = 0usize;
    let mut scr_ok = 0usize;
    let mut total_html_bytes = 0usize;
    let mut total_toon_bytes = 0usize;

    for (url, html) in &decoded_docs {
        total_html_bytes += html.len();
        let slab_res = project_html(html, url, &opts);
        let scr_res = project_html_scraper(html, url, &opts);
        match (slab_res, scr_res) {
            (Ok(a), Ok(b)) => {
                slab_ok += 1;
                scr_ok += 1;
                let toon = to_toon_string(&a, url.as_str());
                total_toon_bytes += toon.len();
                let same_chunks = a.chunks.len() == b.chunks.len()
                    && a.chunks
                        .iter()
                        .zip(b.chunks.iter())
                        .all(|(x, y)| x.role == y.role && x.text == y.text);
                if a.title != b.title
                    || !same_chunks
                    || a.tables.len() != b.tables.len()
                    || a.links != b.links
                {
                    parity_mismatches += 1;
                    if parity_mismatches <= 5 {
                        println!(
                            "PARITY DIFF url={} slab_chunks={} scr_chunks={} slab_tables={} scr_tables={}",
                            url,
                            a.chunks.len(),
                            b.chunks.len(),
                            a.tables.len(),
                            b.tables.len()
                        );
                    }
                }
            }
            (Err(ea), Err(eb)) => {
                println!("BOTH ERR url={} slab={ea} scr={eb}", url);
            }
            (a, b) => {
                parity_mismatches += 1;
                println!(
                    "ASYMMETRIC ERR url={} slab_ok={} scr_ok={}",
                    url,
                    a.is_ok(),
                    b.is_ok()
                );
            }
        }
    }

    println!(
        "Oracle parity: slab_ok={slab_ok}/{} scr_ok={scr_ok}/{} mismatches={parity_mismatches} html_bytes={total_html_bytes} toon_bytes={total_toon_bytes} reduction={:.2}%",
        decoded_docs.len(),
        decoded_docs.len(),
        (1.0 - (total_toon_bytes as f64 / total_html_bytes.max(1) as f64)) * 100.0
    );

    // Warmup
    for (url, html) in decoded_docs.iter().take(10) {
        let _ = project_html(html, url, &opts);
        let _ = project_html_scraper(html, url, &opts);
    }

    // Measure SlabDom
    let rounds = 3usize;
    let mut best_slab_ns = u128::MAX;
    let mut slab_per_doc_ns = Vec::new();
    for _ in 0..rounds {
        let mut per_doc = Vec::with_capacity(decoded_docs.len());
        let t0 = Instant::now();
        for (url, html) in &decoded_docs {
            let d0 = Instant::now();
            let res = project_html(html, url, &opts);
            std::hint::black_box(&res);
            per_doc.push(d0.elapsed().as_nanos());
        }
        let elapsed = t0.elapsed().as_nanos();
        if elapsed < best_slab_ns {
            best_slab_ns = elapsed;
            slab_per_doc_ns = per_doc;
        }
    }

    // Measure ScraperDom
    let mut best_scr_ns = u128::MAX;
    let mut scr_per_doc_ns = Vec::new();
    for _ in 0..rounds {
        let mut per_doc = Vec::with_capacity(decoded_docs.len());
        let t0 = Instant::now();
        for (url, html) in &decoded_docs {
            let d0 = Instant::now();
            let res = project_html_scraper(html, url, &opts);
            std::hint::black_box(&res);
            per_doc.push(d0.elapsed().as_nanos());
        }
        let elapsed = t0.elapsed().as_nanos();
        if elapsed < best_scr_ns {
            best_scr_ns = elapsed;
            scr_per_doc_ns = per_doc;
        }
    }

    slab_per_doc_ns.sort_unstable();
    scr_per_doc_ns.sort_unstable();

    let slab_total_ms = best_slab_ns as f64 / 1_000_000.0;
    let scr_total_ms = best_scr_ns as f64 / 1_000_000.0;
    let speedup = scr_total_ms / slab_total_ms;
    println!(
        "TIMING ({} docs): SlabDom total={slab_total_ms:.3}ms (mean={:.3}ms p50={:.3}ms p95={:.3}ms) | ScraperDom total={scr_total_ms:.3}ms (mean={:.3}ms p50={:.3}ms p95={:.3}ms) | Speedup={speedup:.2}x",
        decoded_docs.len(),
        slab_total_ms / decoded_docs.len() as f64,
        percentile_ms(&slab_per_doc_ns, 0.50),
        percentile_ms(&slab_per_doc_ns, 0.95),
        scr_total_ms / decoded_docs.len() as f64,
        percentile_ms(&scr_per_doc_ns, 0.50),
        percentile_ms(&scr_per_doc_ns, 0.95),
    );

    // Breakdown: parse-only vs project-only
    let mut slab_parse_ns = 0u128;
    let mut slab_proj_ns = 0u128;
    for (url, html) in &decoded_docs {
        let t0 = Instant::now();
        let (dom, w) = athena_core::flat_dom::parse_flat_dom_with_depth(
            html,
            opts.budget.max_parser_nodes,
            opts.budget.max_dom_depth,
        )
        .unwrap();
        slab_parse_ns += t0.elapsed().as_nanos();
        let t1 = Instant::now();
        let res = athena_core::projection::project_dom(&dom, url, &opts, w).unwrap();
        std::hint::black_box(&res);
        slab_proj_ns += t1.elapsed().as_nanos();
    }
    let mut scr_parse_ns = 0u128;
    let mut scr_proj_ns = 0u128;
    for (url, html) in &decoded_docs {
        let t0 = Instant::now();
        let (doc, w) =
            athena_core::dom::parse_html_document_bounded(html, opts.budget.max_parser_nodes)
                .unwrap();
        scr_parse_ns += t0.elapsed().as_nanos();
        let sdom = athena_core::dom::ScraperDom::new(&doc);
        let t1 = Instant::now();
        let res = athena_core::projection::project_dom(&sdom, url, &opts, w).unwrap();
        std::hint::black_box(&res);
        scr_proj_ns += t1.elapsed().as_nanos();
    }
    println!(
        "BREAKDOWN: Slab(parse={:.2}ms, proj={:.2}ms) | Scraper(parse={:.2}ms, proj={:.2}ms)",
        slab_parse_ns as f64 / 1e6,
        slab_proj_ns as f64 / 1e6,
        scr_parse_ns as f64 / 1e6,
        scr_proj_ns as f64 / 1e6,
    );

    if let Some(wpath) = websec_path {
        let web_docs = read_docs(&wpath);
        let mut blocked_any = 0usize;
        let mut err_count = 0usize;
        for (u, cs, raw) in &web_docs {
            let url = Url::parse(u).unwrap_or_else(|_| Url::parse("https://example.com/").unwrap());
            let dec = decode_html_whatwg(raw, None, cs.as_deref());
            match (
                project_html(&dec.text, &url, &opts),
                project_html_scraper(&dec.text, &url, &opts),
            ) {
                (Ok(a), Ok(b)) => {
                    if a.ipi_elements_blocked > 0 {
                        blocked_any += 1;
                    }
                    assert_eq!(
                        a.ipi_elements_blocked, b.ipi_elements_blocked,
                        "IPI block mismatch on {u}"
                    );
                }
                (Err(_), Err(_)) => err_count += 1,
                _ => panic!("asymmetric error on websec {u}"),
            }
        }
        println!(
            "WebSec IPI check ({} docs): docs_with_blocked_ipi={blocked_any} err={err_count} parity=100%",
            web_docs.len()
        );
    }
}
