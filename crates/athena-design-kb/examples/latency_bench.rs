use std::hint::black_box;
use std::time::Instant;

use athena_design_kb::DesignKb;

fn main() {
    // Measure cold load once
    let t_cold = Instant::now();
    let kb = DesignKb::global();
    let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
    let counts = kb.counts();

    let queries = [
        "fintech analytics dashboard swiss minimalism",
        "b2b saas cloud landing page trust blue",
        "ecommerce luxury editorial serif",
        "ai developer tools dark mode monospace",
        "healthcare patient portal accessible high contrast",
    ];

    // Warm-up
    for q in queries {
        black_box(kb.generate_bundle(q, "WarmupApp").unwrap());
    }

    let iterations = 1000usize;
    let mut samples_us = Vec::with_capacity(iterations);
    for i in 0..iterations {
        let q = queries[i % queries.len()];
        let t0 = Instant::now();
        let hits = kb.search(q, 5);
        let bundle = kb.generate_bundle(q, "AthenaBenchmark").unwrap();
        black_box((hits, bundle));
        samples_us.push(t0.elapsed().as_secs_f64() * 1_000.0);
    }
    samples_us.sort_by(f64::total_cmp);

    let p50 = samples_us[iterations / 2];
    let p95 = samples_us[(iterations * 95) / 100];
    let p99 = samples_us[(iterations * 99) / 100];
    let mean = samples_us.iter().sum::<f64>() / iterations as f64;

    println!(
        "cold_load_ms={cold_ms:.3} total_records={} warm_p50_ms={p50:.4} warm_p95_ms={p95:.4} warm_p99_ms={p99:.4} warm_mean_ms={mean:.4}",
        counts.total_records
    );
    assert!(p50 < 5.0, "p50 latency {p50:.4} ms exceeded 5 ms budget");
}
