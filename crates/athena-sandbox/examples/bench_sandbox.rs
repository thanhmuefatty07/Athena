use athena_sandbox::{
    DocInput, ExecutionLimits, SandboxConfig, SandboxEngine, ToonFilterOptions, ToonFilterRuntime,
    compute_token_reduction_pct, estimate_tokens_4char,
};
use serde::Deserialize;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::time::Instant;

#[derive(Deserialize)]
struct RawWcxbRow {
    doc_id: String,
    url: String,
    raw_byte_len: u64,
    html: String,
}

fn percentile_us(sorted_us: &[f64], p: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_us.len() as f64 - 1.0) * p).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)]
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let engine = SandboxEngine::new(SandboxConfig::default())?;
    let runtime = ToonFilterRuntime::new(engine.clone())?;
    let opts = ToonFilterOptions {
        min_score: 0.0,
        max_title_chars: 72,
        max_snippet_chars: 180,
        include_snippet: true,
    };

    // 1. Warm InstancePre::instantiate_async + call latency benchmark
    let sample_doc = DocInput {
        id: "warm-001".to_owned(),
        title: "Athena WASI-P2 Warm Benchmark".to_owned(),
        url: "https://example.org/warm".to_owned(),
        raw_bytes: 32_768,
        score: 0.98,
        text: "Athena pooled Wasmtime 51 runtime with sub-50 microsecond instantiation.".to_owned(),
    };
    for _ in 0..50 {
        let _ = runtime.filter_doc(&sample_doc, opts).await?;
    }

    let mut latencies_us = Vec::with_capacity(500);
    let limits = ExecutionLimits::from(engine.config());
    for _ in 0..500 {
        let t0 = Instant::now();
        let _ = runtime
            .filter_doc_with_limits(&sample_doc, opts, limits)
            .await?;
        latencies_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
    }
    latencies_us.sort_by(f64::total_cmp);
    println!(
        "WARM_INST_CALL_US n=500 min={:.2} p50={:.2} p95={:.2} p99={:.2} max={:.2}",
        latencies_us[0],
        percentile_us(&latencies_us, 0.50),
        percentile_us(&latencies_us, 0.95),
        percentile_us(&latencies_us, 0.99),
        latencies_us[latencies_us.len() - 1],
    );

    // 2. 199-doc curated wcxb_clean benchmark (if exported JSONL path exists)
    let jsonl_path = std::env::var("ATHENA_WCXB_199_JSONL")
        .unwrap_or_else(|_| "/tmp/wcxb_clean_199.jsonl".to_owned());
    if !Path::new(&jsonl_path).exists() {
        println!("SKIP_WCXB_199: {} not found", jsonl_path);
        return Ok(());
    }

    let file = File::open(&jsonl_path)?;
    let reader = BufReader::new(file);
    let mut rows = Vec::with_capacity(199);
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        rows.push(serde_json::from_str::<RawWcxbRow>(&line)?);
    }

    let proj_t0 = Instant::now();
    let mut docs = Vec::with_capacity(rows.len());
    for row in &rows {
        docs.push(DocInput::from_html_bytes(
            &row.doc_id,
            &row.url,
            row.html.as_bytes(),
            0.95,
            512,
        )?);
    }
    let proj_ms = proj_t0.elapsed().as_secs_f64() * 1000.0;

    // 2a. 199 individual sandbox instantiations + calls
    let per_doc_t0 = Instant::now();
    let mut per_doc_outputs = Vec::with_capacity(docs.len());
    for doc in &docs {
        let out = runtime.filter_doc(doc, opts).await?;
        per_doc_outputs.push(out.toon);
    }
    let per_doc_ms = per_doc_t0.elapsed().as_secs_f64() * 1000.0;

    // 2b. Single batch sandbox instantiation + filter_batch call
    let batch_t0 = Instant::now();
    let batch_out = runtime.filter_batch(&docs, opts).await?;
    let batch_ms = batch_t0.elapsed().as_secs_f64() * 1000.0;

    let raw_bytes_total: u64 = rows.iter().map(|r| r.raw_byte_len).sum();
    let raw_tok_4char = estimate_tokens_4char(raw_bytes_total as usize);
    let toon_tok_4char = estimate_tokens_4char(batch_out.toon.len());
    let reduction_4char = compute_token_reduction_pct(raw_tok_4char, toon_tok_4char);

    let out_toon_path = "/tmp/wcxb_clean_199_toon.txt";
    std::fs::write(out_toon_path, &batch_out.toon)?;

    println!(
        "WCXB_199 n={} raw_bytes={} proj_ms={:.2} sandbox_199x_ms={:.2} sandbox_batch_ms={:.2} toon_bytes={} raw_4char={:.0} toon_4char={:.0} reduction_4char_pct={:.4} fuel={}",
        docs.len(),
        raw_bytes_total,
        proj_ms,
        per_doc_ms,
        batch_ms,
        batch_out.toon.len(),
        raw_tok_4char,
        toon_tok_4char,
        reduction_4char,
        batch_out.fuel_consumed,
    );
    Ok(())
}
