use std::env;
use std::fs;
use std::hint::black_box;
use std::time::Instant;

use athena_visual_diff::{VisualDiff, VisualDiffConfig, decode_png_to_rgba};

fn stats(mut times_ms: Vec<f64>) -> (f64, f64, f64, f64) {
    times_ms.sort_by(f64::total_cmp);
    let n = times_ms.len();
    let p50 = times_ms[n / 2];
    let p95_idx = ((0.95 * (n - 1) as f64).round() as usize).min(n - 1);
    let p95 = times_ms[p95_idx];
    let min = times_ms[0];
    let mean = times_ms.iter().sum::<f64>() / (n as f64);
    (p50, p95, min, mean)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage: parity_bench <expected.png> <actual.png> [--bench]");
        std::process::exit(2);
    }
    let exp_bytes = fs::read(&args[1]).expect("read expected png");
    let act_bytes = fs::read(&args[2]).expect("read actual png");
    let exp = decode_png_to_rgba(&exp_bytes).expect("decode expected");
    let act = decode_png_to_rgba(&act_bytes).expect("decode actual");
    assert_eq!((exp.width, exp.height), (act.width, act.height));

    let engine_metrics = VisualDiff::new(VisualDiffConfig::metrics_only());
    let rep_metrics = engine_metrics
        .compare_rgba(&exp.data, &act.data, exp.width, exp.height)
        .expect("compare metrics_only");

    let engine_with_diff = VisualDiff::new(VisualDiffConfig::with_diff_rgba());
    let rep_diff = engine_with_diff
        .compare_rgba(&exp.data, &act.data, exp.width, exp.height)
        .expect("compare with diff");
    assert_eq!(rep_metrics.diff_pixels, rep_diff.diff_pixels);

    let do_bench = args.iter().any(|a| a == "--bench");
    if do_bench {
        let warmup = 5;
        let iters = 30;
        for _ in 0..warmup {
            black_box(
                engine_metrics
                    .compare_rgba(&exp.data, &act.data, exp.width, exp.height)
                    .unwrap(),
            );
        }
        let mut t_metrics = Vec::with_capacity(iters);
        for _ in 0..iters {
            let t0 = Instant::now();
            let r = engine_metrics
                .compare_rgba(&exp.data, &act.data, exp.width, exp.height)
                .unwrap();
            t_metrics.push(t0.elapsed().as_secs_f64() * 1000.0);
            black_box(r.diff_pixels);
        }

        for _ in 0..warmup {
            black_box(
                engine_with_diff
                    .compare_rgba(&exp.data, &act.data, exp.width, exp.height)
                    .unwrap(),
            );
        }
        let mut t_with_diff = Vec::with_capacity(iters);
        for _ in 0..iters {
            let t0 = Instant::now();
            let r = engine_with_diff
                .compare_rgba(&exp.data, &act.data, exp.width, exp.height)
                .unwrap();
            t_with_diff.push(t0.elapsed().as_secs_f64() * 1000.0);
            black_box(r.diff_pixels);
        }

        let (m_p50, m_p95, m_min, m_mean) = stats(t_metrics);
        let (d_p50, d_p95, d_min, d_mean) = stats(t_with_diff);
        println!(
            "{{\"width\":{},\"height\":{},\"total_pixels\":{},\"diff_pixels\":{},\"aa_pixels\":{},\"mismatch_percent\":{:.6},\"ssim\":{:.6},\"bbox_count\":{},\"metrics_only_ms\":{{\"p50\":{:.3},\"p95\":{:.3},\"min\":{:.3},\"mean\":{:.3}}},\"with_diff_rgba_ms\":{{\"p50\":{:.3},\"p95\":{:.3},\"min\":{:.3},\"mean\":{:.3}}}}}",
            rep_metrics.width,
            rep_metrics.height,
            rep_metrics.total_pixels,
            rep_metrics.diff_pixels,
            rep_metrics.aa_pixels,
            rep_metrics.mismatch_percent,
            rep_metrics.ssim,
            rep_metrics.bounding_boxes.len(),
            m_p50,
            m_p95,
            m_min,
            m_mean,
            d_p50,
            d_p95,
            d_min,
            d_mean,
        );
    } else {
        println!(
            "{{\"width\":{},\"height\":{},\"total_pixels\":{},\"diff_pixels\":{},\"aa_pixels\":{},\"mismatch_percent\":{:.6},\"ssim\":{:.6},\"bbox_count\":{}}}",
            rep_metrics.width,
            rep_metrics.height,
            rep_metrics.total_pixels,
            rep_metrics.diff_pixels,
            rep_metrics.aa_pixels,
            rep_metrics.mismatch_percent,
            rep_metrics.ssim,
            rep_metrics.bounding_boxes.len(),
        );
    }
}
