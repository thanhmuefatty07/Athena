use std::io::Cursor;

use athena_visual_diff::{
    DiffBoundingBox, VisualDiff, VisualDiffConfig, VisualDiffError, decode_png_to_rgba,
    encode_rgba_to_png, oklab_hyab_distance, srgb_to_oklab,
};
use proptest::prelude::*;

fn solid_rgba(width: u32, height: u32, rgba: [u8; 4]) -> Vec<u8> {
    let n = (width as usize) * (height as usize);
    let mut buf = Vec::with_capacity(n * 4);
    for _ in 0..n {
        buf.extend_from_slice(&rgba);
    }
    buf
}

fn fill_rect(buf: &mut [u8], img_w: u32, x0: u32, y0: u32, w: u32, h: u32, rgba: [u8; 4]) {
    for y in y0..y0 + h {
        for x in x0..x0 + w {
            let off = ((y * img_w + x) * 4) as usize;
            buf[off..off + 4].copy_from_slice(&rgba);
        }
    }
}

fn set_px(buf: &mut [u8], img_w: u32, x: u32, y: u32, rgba: [u8; 4]) {
    let off = ((y * img_w + x) * 4) as usize;
    buf[off..off + 4].copy_from_slice(&rgba);
}

#[test]
fn oklab_hyab_black_white_is_unity() {
    let (l0, a0, b0) = srgb_to_oklab(0, 0, 0);
    let (l1, a1, b1) = srgb_to_oklab(255, 255, 255);
    assert!(l0.abs() < 1e-9);
    assert!((l1 - 1.0).abs() < 1e-6);
    assert!(a0.abs() < 1e-6 && b0.abs() < 1e-6);
    assert!(a1.abs() < 1e-5 && b1.abs() < 1e-5);
    let dist = oklab_hyab_distance([0, 0, 0], [255, 255, 255]);
    assert!((dist - 1.0).abs() < 1e-4, "expected ~1.0, got {dist}");
    assert_eq!(oklab_hyab_distance([42, 128, 200], [42, 128, 200]), 0.0);
}

#[test]
fn identical_images_return_zero_diff_and_unit_ssim() {
    let mut img = solid_rgba(64, 48, [240, 244, 248, 255]);
    fill_rect(&mut img, 64, 10, 10, 20, 12, [15, 118, 110, 255]);

    let engine = VisualDiff::new(VisualDiffConfig::with_diff_rgba());
    let report = engine.compare_rgba(&img, &img, 64, 48).unwrap();
    assert_eq!(report.diff_pixels, 0);
    assert_eq!(report.aa_pixels, 0);
    assert_eq!(report.mismatch_ratio, 0.0);
    assert_eq!(report.mismatch_percent, 0.0);
    assert!((report.ssim - 1.0).abs() < 1e-12);
    assert!(report.bounding_boxes.is_empty());

    let diff_rgba = report.diff_rgba.as_ref().unwrap();
    assert_eq!(diff_rgba.len(), 64 * 48 * 4);
    assert!(diff_rgba.as_chunks::<4>().0.iter().all(|px| px[3] == 255));

    let png = report.encode_diff_png().unwrap().unwrap();
    let decoded = decode_png_to_rgba(&png).unwrap();
    assert_eq!(decoded.width, 64);
    assert_eq!(decoded.height, 48);
    assert_eq!(decoded.data, *diff_rgba);
}

#[test]
fn diff_mask_draws_transparent_background_for_matching_pixels() {
    let a = solid_rgba(16, 16, [255, 255, 255, 255]);
    let mut b = a.clone();
    fill_rect(&mut b, 16, 4, 4, 3, 3, [0, 0, 0, 255]);

    let cfg = VisualDiffConfig {
        diff_mask: true,
        diff_color_alt: Some([0, 200, 255]),
        ..VisualDiffConfig::with_diff_rgba()
    };
    let report = VisualDiff::new(cfg).compare_rgba(&a, &b, 16, 16).unwrap();
    assert_eq!(report.diff_pixels, 9);
    let out = report.diff_rgba.as_ref().unwrap();
    // Unchanged corner is transparent [0,0,0,0]
    assert_eq!(&out[0..4], &[0, 0, 0, 0]);
    // Darker changed pixel uses diff_color_alt
    let off = ((4 * 16 + 4) * 4) as usize;
    assert_eq!(&out[off..off + 4], &[0, 200, 255, 255]);
}

#[test]
fn antialiased_edge_pixels_excluded_unless_include_aa_is_enabled() {
    // Build a 16x16 white canvas with a crisp dark block on rows 4..12, cols 4..12,
    // and place an anti-aliased gray pixel along the diagonal corner ramp.
    let mut a = solid_rgba(16, 16, [255, 255, 255, 255]);
    fill_rect(&mut a, 16, 4, 4, 8, 8, [0, 0, 0, 255]);
    let mut b = a.clone();
    // At (4, 4), in `a` it is black [0,0,0], surrounded by white above/left and black right/below,
    // wait: make (4, 4) mid-gray in `b` so it sits on an intensity ramp between white and black siblings.
    set_px(&mut b, 16, 4, 4, [128, 128, 128, 255]);
    // Wait: (3,3) is white with 5+ white neighbors, (5,5) is black with 5+ black neighbors,
    // (4,4) in `b` has both brighter and darker neighbors and zero/few equal siblings -> AA!

    let rep_no_aa = VisualDiff::new(VisualDiffConfig::with_diff_rgba())
        .compare_rgba(&a, &b, 16, 16)
        .unwrap();
    let rep_with_aa = VisualDiff::new(VisualDiffConfig {
        include_aa: true,
        ..VisualDiffConfig::default()
    })
    .compare_rgba(&a, &b, 16, 16)
    .unwrap();

    assert_eq!(rep_no_aa.diff_pixels, 0);
    assert_eq!(rep_no_aa.aa_pixels, 1);
    assert_eq!(rep_with_aa.diff_pixels, 1);
    assert_eq!(rep_with_aa.aa_pixels, 0);
    let out = rep_no_aa.diff_rgba.as_ref().unwrap();
    let off = ((4 * 16 + 4) * 4) as usize;
    assert_eq!(&out[off..off + 4], &[255, 255, 0, 255]);
}

#[test]
fn dsu_merges_8_connected_components_and_sorts_by_area_desc() {
    let a = solid_rgba(40, 30, [255, 255, 255, 255]);
    let mut b = a.clone();
    // Small component: 2x2 = 4 pixels, area 4
    fill_rect(&mut b, 40, 2, 2, 2, 2, [200, 0, 0, 255]);
    // Diagonal staircase component: (10,10), (11,11), (12,12) -> 8-connected 3x3 bbox (area 9, 3 px)
    set_px(&mut b, 40, 10, 10, [0, 0, 200, 255]);
    set_px(&mut b, 40, 11, 11, [0, 0, 200, 255]);
    set_px(&mut b, 40, 12, 12, [0, 0, 200, 255]);
    // Large component: 6x4 = 24 pixels, area 24
    fill_rect(&mut b, 40, 20, 10, 6, 4, [0, 150, 0, 255]);

    let cfg = VisualDiffConfig {
        include_aa: true,
        ..VisualDiffConfig::default()
    };
    let report = VisualDiff::new(cfg).compare_rgba(&a, &b, 40, 30).unwrap();
    assert_eq!(report.diff_pixels, 4 + 3 + 24);
    assert!(report.diff_rgba.is_none());
    assert_eq!(
        report.bounding_boxes,
        vec![
            DiffBoundingBox {
                x: 20,
                y: 10,
                width: 6,
                height: 4,
                changed_pixels: 24,
            },
            DiffBoundingBox {
                x: 10,
                y: 10,
                width: 3,
                height: 3,
                changed_pixels: 3,
            },
            DiffBoundingBox {
                x: 2,
                y: 2,
                width: 2,
                height: 2,
                changed_pixels: 4,
            },
        ]
    );
}

#[test]
fn ssim_handles_non_multiple_of_8_and_small_dimensions() {
    // 17x17 differing only in the bottom-right remainder pixel (16, 16)
    let a = solid_rgba(17, 17, [255, 255, 255, 255]);
    let mut b = a.clone();
    set_px(&mut b, 17, 16, 16, [0, 0, 0, 255]);
    let rep = VisualDiff::new(VisualDiffConfig::metrics_only())
        .compare_rgba(&a, &b, 17, 17)
        .unwrap();
    assert!(rep.ssim < 1.0 && rep.ssim > 0.5, "got ssim {}", rep.ssim);

    // 4x4 < 8x8 fallback
    let s1 = solid_rgba(4, 4, [0, 0, 0, 255]);
    let s2 = solid_rgba(4, 4, [255, 255, 255, 255]);
    let rep_small = VisualDiff::new(VisualDiffConfig::metrics_only())
        .compare_rgba(&s1, &s2, 4, 4)
        .unwrap();
    assert!(
        rep_small.ssim < 0.01,
        "expected near-0 ssim, got {}",
        rep_small.ssim
    );
}

#[test]
fn png_decodes_rgb_and_grayscale_and_compares() {
    let mut rgb_png = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut rgb_png, 4, 4);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().unwrap();
        w.write_image_data(&[120u8; 4 * 4 * 3]).unwrap();
    }
    let mut gray_png = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut gray_png, 4, 4);
        enc.set_color(png::ColorType::Grayscale);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().unwrap();
        w.write_image_data(&[120u8; 4 * 4]).unwrap();
    }

    let report = VisualDiff::default()
        .compare_png(&rgb_png, &gray_png)
        .unwrap();
    assert_eq!(report.diff_pixels, 0);
    assert!((report.ssim - 1.0).abs() < 1e-12);

    // Also test encode_rgba_to_png roundtrip
    let rgba = solid_rgba(4, 4, [120, 120, 120, 255]);
    let encoded = encode_rgba_to_png(&rgba, 4, 4).unwrap();
    let decoded = decode_png_to_rgba(&encoded).unwrap();
    assert_eq!(decoded.data, rgba);
}

#[test]
fn validation_errors_are_reported_cleanly() {
    let engine = VisualDiff::default();
    assert!(matches!(
        engine.compare_rgba(&[], &[], 0, 10),
        Err(VisualDiffError::InvalidDimensions { .. })
    ));
    assert!(matches!(
        engine.compare_rgba(&[0; 16], &[0; 12], 2, 2),
        Err(VisualDiffError::BufferLengthMismatch {
            label: "actual_rgba",
            ..
        })
    ));
    let bad_thresh = VisualDiff::new(VisualDiffConfig {
        threshold: 1.5,
        ..VisualDiffConfig::default()
    });
    assert!(matches!(
        bad_thresh.compare_rgba(&[0; 16], &[0; 16], 2, 2),
        Err(VisualDiffError::InvalidThreshold(_))
    ));
    let bad_alpha = VisualDiff::new(VisualDiffConfig {
        alpha: f64::NAN,
        ..VisualDiffConfig::default()
    });
    assert!(matches!(
        bad_alpha.compare_rgba(&[0; 16], &[0; 16], 2, 2),
        Err(VisualDiffError::InvalidAlpha(_))
    ));
    let png_a = encode_rgba_to_png(&[0; 16], 2, 2).unwrap();
    let png_b = encode_rgba_to_png(&[0; 36], 3, 3).unwrap();
    assert!(matches!(
        engine.compare_png(&png_a, &png_b),
        Err(VisualDiffError::DimensionMismatch { .. })
    ));
    assert!(matches!(
        decode_png_to_rgba(b"not a png"),
        Err(VisualDiffError::PngDecode(_))
    ));
    let mut bad_out = [0u8; 8];
    assert!(matches!(
        engine.compare_rgba_into(&[0; 16], &[0; 16], 2, 2, Some(&mut bad_out)),
        Err(VisualDiffError::BufferLengthMismatch {
            label: "diff_rgba_out",
            ..
        })
    ));
    // Ensure Cursor import isn't unused if png_io is tested
    let _ = Cursor::new(&png_a);
}

proptest! {
    #[test]
    fn prop_symmetry_and_invariants(
        w in 8u32..24,
        h in 8u32..24,
        seed_a in prop::collection::vec(any::<u8>(), 24*24*4),
        seed_b in prop::collection::vec(any::<u8>(), 24*24*4),
        include_aa in any::<bool>(),
    ) {
        let len = (w as usize) * (h as usize) * 4;
        let a = &seed_a[..len];
        let b = &seed_b[..len];
        let engine = VisualDiff::new(VisualDiffConfig {
            include_aa,
            emit_diff_rgba: false,
            ..VisualDiffConfig::default()
        });
        let r1 = engine.compare_rgba(a, b, w, h).unwrap();
        let r2 = engine.compare_rgba(b, a, w, h).unwrap();

        prop_assert_eq!(r1.diff_pixels, r2.diff_pixels);
        prop_assert_eq!(r1.aa_pixels, r2.aa_pixels);
        prop_assert!((r1.ssim - r2.ssim).abs() < 1e-12);
        prop_assert!((0.0..=1.0).contains(&r1.ssim));
        prop_assert_eq!(&r1.bounding_boxes, &r2.bounding_boxes);
        let bbox_px: u64 = r1.bounding_boxes.iter().map(|bb| bb.changed_pixels).sum();
        prop_assert_eq!(bbox_px, r1.diff_pixels);
    }
}

#[test]
fn report_serializes_cleanly_to_json() {
    let a = solid_rgba(16, 16, [255, 255, 255, 255]);
    let mut b = a.clone();
    fill_rect(&mut b, 16, 2, 2, 4, 4, [20, 20, 20, 255]);
    let rep = VisualDiff::new(VisualDiffConfig::metrics_only())
        .compare_rgba(&a, &b, 16, 16)
        .unwrap();
    let json = serde_json::to_string(&rep).unwrap();
    let rt: athena_visual_diff::VisualDiffReport = serde_json::from_str(&json).unwrap();
    assert_eq!(rep.diff_pixels, rt.diff_pixels);
    assert_eq!(rep.bounding_boxes, rt.bounding_boxes);
}

#[test]
fn pixelmatch_v8_synthetic_parity_matches_exact_counts() {
    // Matches real Node pixelmatch@8.0.0 output verified against /tmp/pm_test:
    // 1. Subpixel AA diagonal stroke: 0 diff pixels
    let mut aa_a = solid_rgba(200, 100, [248, 250, 252, 255]);
    let mut aa_b = aa_a.clone();
    for i in 0..60u32 {
        set_px(&mut aa_a, 200, 20 + i, 20 + i, [15, 23, 42, 255]);
        set_px(&mut aa_a, 200, 21 + i, 20 + i, [120, 130, 145, 255]);
        set_px(&mut aa_a, 200, 19 + i, 20 + i, [180, 190, 200, 255]);
        set_px(&mut aa_b, 200, 20 + i, 20 + i, [15, 23, 42, 255]);
        set_px(&mut aa_b, 200, 21 + i, 20 + i, [90, 105, 120, 255]);
        set_px(&mut aa_b, 200, 19 + i, 20 + i, [205, 212, 220, 255]);
    }
    let eng = VisualDiff::default();
    let r_aa = eng.compare_rgba(&aa_a, &aa_b, 200, 100).unwrap();
    assert_eq!(r_aa.diff_pixels, 0);

    // 2. Button shift (2px horizontal shift + hover color): 200 diff pixels
    let mut btn_a = solid_rgba(320, 160, [255, 255, 255, 255]);
    fill_rect(&mut btn_a, 320, 40, 50, 120, 40, [15, 118, 110, 255]);
    fill_rect(&mut btn_a, 320, 55, 65, 90, 10, [255, 255, 255, 255]);
    let mut btn_b = solid_rgba(320, 160, [255, 255, 255, 255]);
    fill_rect(&mut btn_b, 320, 42, 50, 120, 40, [17, 94, 89, 255]);
    fill_rect(&mut btn_b, 320, 57, 65, 90, 10, [255, 255, 255, 255]);
    let r_btn = eng.compare_rgba(&btn_a, &btn_b, 320, 160).unwrap();
    assert_eq!(r_btn.diff_pixels, 200);

    // 3. Layout shift + semi-transparent shadow: 2040 diff pixels
    let mut lay_a = solid_rgba(400, 300, [241, 245, 249, 255]);
    fill_rect(&mut lay_a, 400, 20, 20, 360, 60, [255, 255, 255, 255]);
    fill_rect(&mut lay_a, 400, 20, 100, 170, 150, [255, 255, 255, 255]);
    fill_rect(&mut lay_a, 400, 210, 100, 170, 150, [255, 255, 255, 255]);
    fill_rect(&mut lay_a, 400, 20, 250, 170, 6, [0, 0, 0, 40]);
    let mut lay_b = solid_rgba(400, 300, [241, 245, 249, 255]);
    fill_rect(&mut lay_b, 400, 20, 20, 360, 60, [255, 255, 255, 255]);
    fill_rect(&mut lay_b, 400, 20, 108, 170, 150, [255, 255, 255, 255]);
    fill_rect(&mut lay_b, 400, 210, 108, 170, 150, [255, 255, 255, 255]);
    fill_rect(&mut lay_b, 400, 20, 258, 170, 6, [0, 0, 0, 60]);
    let r_lay = eng.compare_rgba(&lay_a, &lay_b, 400, 300).unwrap();
    assert_eq!(r_lay.diff_pixels, 2040);
}

#[test]
fn wave6_exact_32x32_8x8_rect_at_4_6_reports_6_25_percent_and_exact_bbox() {
    let a = solid_rgba(32, 32, [249, 249, 249, 255]);
    let mut b = a.clone();
    fill_rect(&mut b, 32, 4, 6, 8, 8, [10, 10, 10, 255]);

    let engine = VisualDiff::new(VisualDiffConfig {
        include_aa: true,
        ..VisualDiffConfig::default()
    });
    let report = engine.compare_rgba(&a, &b, 32, 32).expect("compare");
    assert_eq!(
        report.diff_pixels, 64,
        "8x8 rect must change exactly 64 pixels"
    );
    assert!(
        (report.mismatch_percent - 6.25).abs() < 1e-9,
        "64/1024 must be exactly 6.25%, got {}",
        report.mismatch_percent
    );
    assert_eq!(report.bounding_boxes.len(), 1);
    assert_eq!(
        report.bounding_boxes[0],
        DiffBoundingBox {
            x: 4,
            y: 6,
            width: 8,
            height: 8,
            changed_pixels: 64,
        }
    );
}
