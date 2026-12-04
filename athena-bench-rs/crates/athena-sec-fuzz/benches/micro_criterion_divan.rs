#![forbid(unsafe_code)]
#![cfg(not(loom))]

//! Compile-verified `criterion 0.8.2` + `divan 0.1.21` microbenchmarks on `athena_core_v2`
//! and `athena_sec_fuzz` security-critical hot paths.
//!
//! Run with Criterion (default):
//!   `cargo bench --manifest-path athena-bench-rs/Cargo.toml -p athena-sec-fuzz`
//! Run with Divan:
//!   `ATHENA_BENCH_ENGINE=divan cargo bench --manifest-path athena-bench-rs/Cargo.toml -p athena-sec-fuzz`

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use athena_core_v2::ip_policy;
use athena_core_v2::network::{ContentEncodingMode, decode_content_encoding};
use athena_core_v2::projection::{ParseLimits, parse_html_with_limits};
use athena_core_v2::rank::PreparedRank;
use athena_core_v2::table::{Cell, Row, expand_tolerant, ground_grid_cells};
use athena_sec_fuzz::claude_bughunter::{
    build_test_gzip_member_with_empty_blocks, sanitize_html_for_rag,
};
use athena_sec_fuzz::cloudflare_regressions::ground_grid_cells_bounded;
use criterion::Criterion;
use url::Url;

const SAMPLE_HTML: &str = "<html><body><main><h1>Athena Research</h1>\
<p>High-throughput Rust HTML5 projection benchmark document with structured prose and links.</p>\
<div hidden><p>ATHENA_CANARY_BENCH_HIDDEN</p></div>\
<p><a href=\"/paper\">Read the benchmark paper</a></p></main></body></html>";

fn sample_table_rows() -> Vec<Row> {
    let mut rows = vec![Row {
        group: 0,
        cells: (0..4)
            .map(|c| Cell {
                text: format!("ColHeader{c}"),
                rowspan: 1,
                colspan: 1,
                is_header: true,
            })
            .collect(),
    }];
    for r in 0..8 {
        rows.push(Row {
            group: 1,
            cells: (0..4)
                .map(|c| Cell {
                    text: format!("val_{r}_{c}"),
                    rowspan: 1,
                    colspan: 1,
                    is_header: c == 0,
                })
                .collect(),
        });
    }
    rows
}

fn bench_criterion_hot_paths(c: &mut Criterion) {
    let base = Url::parse("https://example.org/bench").expect("valid url");
    let rows = sample_table_rows();
    let grid = expand_tolerant(&rows, 32, 16).expect("grid");
    let proj = parse_html_with_limits(SAMPLE_HTML, &base, ParseLimits::default()).expect("proj");
    let prepared = PreparedRank::new(&proj.chunks);
    let gzip_wire = build_test_gzip_member_with_empty_blocks(0, SAMPLE_HTML.as_bytes());
    let ips = [
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V6("::ffff:127.0.0.1".parse::<Ipv6Addr>().expect("v6")),
    ];

    let mut group = c.benchmark_group("athena_core_v2_security_hot_paths");

    group.bench_function("ip_policy_is_public_candidate_3x", |b| {
        b.iter(|| {
            let mut acc = 0usize;
            for &ip in black_box(&ips) {
                acc += usize::from(ip_policy::is_public_candidate(ip));
            }
            black_box(acc)
        });
    });

    group.bench_function("projection_parse_html_with_limits", |b| {
        b.iter(|| {
            let p = parse_html_with_limits(
                black_box(SAMPLE_HTML),
                black_box(&base),
                ParseLimits::default(),
            )
            .expect("parse");
            black_box(p.chunks.len())
        });
    });

    group.bench_function("sanitizer_sanitize_html_for_rag", |b| {
        b.iter(|| {
            let doc = sanitize_html_for_rag(black_box(SAMPLE_HTML), black_box(&base));
            black_box(doc.visible_text.len())
        });
    });

    group.bench_function("table_ground_baseline_vs_bounded", |b| {
        b.iter(|| {
            let g1 = ground_grid_cells(black_box(&grid));
            let g2 = ground_grid_cells_bounded(black_box(&grid), 65_536).expect("bounded");
            black_box((g1.len(), g2.total_retained_bytes))
        });
    });

    group.bench_function("rank_prepared_top_indices", |b| {
        b.iter(|| {
            let top = prepared.top_indices(black_box("rust html5 projection"), 5);
            black_box(top.len())
        });
    });

    group.bench_function("network_decode_gzip", |b| {
        b.iter(|| {
            let out =
                decode_content_encoding(black_box(&gzip_wire), ContentEncodingMode::Gzip, 65_536)
                    .expect("gzip");
            black_box(out.len())
        });
    });

    group.finish();
}

#[divan::bench]
fn divan_ip_policy_ssrf_check() -> bool {
    let ip = divan::black_box(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)));
    ip_policy::is_public_candidate(ip)
}

#[divan::bench]
fn divan_projection_parse_html() -> usize {
    let base = Url::parse("https://example.org/divan").expect("url");
    let p = parse_html_with_limits(
        divan::black_box(SAMPLE_HTML),
        divan::black_box(&base),
        ParseLimits::default(),
    )
    .expect("parse");
    p.chunks.len()
}

#[divan::bench]
fn divan_rag_sanitizer() -> usize {
    let base = Url::parse("https://example.org/divan").expect("url");
    sanitize_html_for_rag(divan::black_box(SAMPLE_HTML), divan::black_box(&base))
        .visible_text
        .len()
}

#[divan::bench]
fn divan_table_bounded_grounding() -> usize {
    let rows = sample_table_rows();
    let grid = expand_tolerant(&rows, 32, 16).expect("grid");
    ground_grid_cells_bounded(divan::black_box(&grid), 65_536)
        .expect("bounded")
        .total_retained_bytes
}

fn main() {
    if std::env::var("ATHENA_BENCH_ENGINE").is_ok_and(|v| v.eq_ignore_ascii_case("divan")) {
        divan::main();
    } else {
        let mut criterion = Criterion::default().configure_from_args();
        bench_criterion_hot_paths(&mut criterion);
        criterion.final_summary();
    }
}
