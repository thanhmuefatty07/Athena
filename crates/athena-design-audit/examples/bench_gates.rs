use athena_design_audit::{AuditOptions, audit_html, audit_html_with_options};
use std::hint::black_box;
use std::time::Instant;

fn bench_ms<F: FnMut()>(iters: usize, mut f: F) -> (f64, f64) {
    for _ in 0..5 {
        f();
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        f();
        samples.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    samples.sort_by(f64::total_cmp);
    let p50 = samples[samples.len() / 2];
    let p95 = samples[(samples.len() * 95) / 100];
    (p50, p95)
}

fn main() {
    let mut bomb_frag = String::with_capacity(5000 * 11 + 64);
    for _ in 0..5000 {
        bomb_frag.push_str("<div>");
    }
    bomb_frag.push_str("<span>payload</span>");
    for _ in 0..5000 {
        bomb_frag.push_str("</div>");
    }

    let bomb_doc = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"></head><body>{bomb_frag}</body></html>"
    );

    let (frag_p50, frag_p95) = bench_ms(30, || {
        black_box(audit_html(&bomb_frag).unwrap());
    });
    let (doc_p50, doc_p95) = bench_ms(30, || {
        black_box(audit_html(&bomb_doc).unwrap());
    });
    let full_opts = AuditOptions {
        max_depth: 10_000,
        ..AuditOptions::default()
    };
    let (full_p50, full_p95) = bench_ms(30, || {
        black_box(audit_html_with_options(&bomb_doc, &full_opts).unwrap());
    });

    println!(
        "depth_5000_frag_p50_ms={frag_p50:.4} depth_5000_frag_p95_ms={frag_p95:.4} \
         depth_5000_doc_p50_ms={doc_p50:.4} depth_5000_doc_p95_ms={doc_p95:.4} \
         depth_5000_full_p50_ms={full_p50:.4} depth_5000_full_p95_ms={full_p95:.4}"
    );
}
