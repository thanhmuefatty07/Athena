#![forbid(unsafe_code)]
//! Parallel perceptual visual diff engine for Athena vNext.
//!
//! Combines:
//! - **OKLab HyAB** perceptual color distance (`|ΔLr| + sqrt(Δa² + Δb²)`),
//! - **3×3 anti-aliasing detection** matching `mapbox/pixelmatch` v8.0.0 semantics,
//! - **8×8 windowed luminance SSIM** (`0.0..=1.0`),
//! - **Disjoint-Set Union (DSU)** 8-connected bounding boxes sorted by area descending, and
//! - **Pure-Rust PNG encode/decode** for RGBA diff visualizations.

pub mod aa;
pub mod bbox;
pub mod error;
pub mod oklab;
pub mod png_io;
pub mod ssim;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

pub use bbox::DiffBoundingBox;
pub use error::VisualDiffError;
pub use oklab::{oklab_hyab_distance, srgb_to_oklab};
pub use png_io::{
    MAX_IMAGE_DIM, MAX_IMAGE_PIXELS, MAX_PNG_DECODE_BYTES, RgbaImage, decode_png_to_rgba,
    encode_rgba_to_png, validate_image_dimensions,
};

use aa::is_antialiased;
use bbox::runs_to_bboxes;
use oklab::{OklabCache, OklabLuts, color_delta_v8, luts, with_oklab_cache};
use ssim::compute_ssim_8x8;

/// Configuration for [`VisualDiff`], modeled on `pixelmatch` v8.0.0 options.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualDiffConfig {
    /// Matching threshold in `0.0..=1.0` (maximum OKLab HyAB distance; `1.0` is black vs white).
    pub threshold: f64,
    /// When `true`, anti-aliased pixels are counted as diffs rather than excluded.
    pub include_aa: bool,
    /// Opacity (`0.0..=1.0`) of the grayscale original background in diff output.
    pub alpha: f64,
    /// RGB color used to highlight excluded anti-aliased pixels in diff output.
    pub aa_color: [u8; 3],
    /// RGB color used to highlight differing pixels (`actual` lighter or equal).
    pub diff_color: [u8; 3],
    /// Optional RGB color for differing pixels where `actual` is darker than `expected`.
    pub diff_color_alt: Option<[u8; 3]>,
    /// When `true`, draw diff pixels over a transparent `[0, 0, 0, 0]` mask instead of gray background.
    pub diff_mask: bool,
    /// When `true`, blend semi-transparent pixels over a deterministic checkerboard; otherwise white.
    pub checkerboard: bool,
    /// When `true`, [`VisualDiff::compare_rgba`] populates [`VisualDiffReport::diff_rgba`].
    pub emit_diff_rgba: bool,
}

impl Default for VisualDiffConfig {
    fn default() -> Self {
        Self {
            threshold: 0.1,
            include_aa: false,
            alpha: 0.1,
            aa_color: [255, 255, 0],
            diff_color: [255, 0, 0],
            diff_color_alt: None,
            diff_mask: false,
            checkerboard: true,
            emit_diff_rgba: false,
        }
    }
}

impl VisualDiffConfig {
    /// Returns a configuration tuned for fast metrics + bounding boxes without rendering `diff_rgba`.
    pub fn metrics_only() -> Self {
        Self::default()
    }

    /// Returns a configuration that also renders the raw RGBA diff visualization buffer.
    pub fn with_diff_rgba() -> Self {
        Self {
            emit_diff_rgba: true,
            ..Self::default()
        }
    }

    fn validate(&self) -> Result<(), VisualDiffError> {
        if !self.threshold.is_finite() || !(0.0..=1.0).contains(&self.threshold) {
            return Err(VisualDiffError::InvalidThreshold(self.threshold));
        }
        if !self.alpha.is_finite() || !(0.0..=1.0).contains(&self.alpha) {
            return Err(VisualDiffError::InvalidAlpha(self.alpha));
        }
        Ok(())
    }
}

/// Output produced by [`VisualDiff::compare_rgba`] and [`VisualDiff::compare_png`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualDiffReport {
    pub width: u32,
    pub height: u32,
    pub total_pixels: u64,
    pub diff_pixels: u64,
    pub aa_pixels: u64,
    /// Fraction of differing pixels (`diff_pixels / total_pixels` in `0.0..=1.0`).
    pub mismatch_ratio: f64,
    /// Percentage of differing pixels (`mismatch_ratio * 100.0` in `0.0..=100.0`).
    pub mismatch_percent: f64,
    /// 8×8 windowed luminance SSIM (`0.0..=1.0`, higher is more similar).
    pub ssim: f64,
    /// Connected-component bounding boxes of changed pixels, sorted by area descending.
    pub bounding_boxes: Vec<DiffBoundingBox>,
    /// Optional raw RGBA8 diff visualization (`4 * width * height` bytes).
    pub diff_rgba: Option<Vec<u8>>,
}

impl VisualDiffReport {
    /// Encodes `diff_rgba` into PNG bytes if raw diff output was generated.
    pub fn encode_diff_png(&self) -> Result<Option<Vec<u8>>, VisualDiffError> {
        match &self.diff_rgba {
            Some(rgba) => encode_rgba_to_png(rgba, self.width, self.height).map(Some),
            None => Ok(None),
        }
    }
}

/// Parallel perceptual visual diff engine.
#[derive(Debug, Clone)]
pub struct VisualDiff {
    config: VisualDiffConfig,
}

impl Default for VisualDiff {
    fn default() -> Self {
        Self::new(VisualDiffConfig::default())
    }
}

impl VisualDiff {
    /// Creates a new [`VisualDiff`] engine with the given configuration.
    pub fn new(config: VisualDiffConfig) -> Self {
        Self { config }
    }

    /// Returns the active configuration.
    pub fn config(&self) -> &VisualDiffConfig {
        &self.config
    }

    /// Compares two equal-sized RGBA8 buffers (`expected_rgba`, `actual_rgba`), returning
    /// perceptual OKLab HyAB+AA mismatch counts, 8×8 SSIM, DSU bounding boxes, and optional diff RGBA.
    pub fn compare_rgba(
        &self,
        expected_rgba: &[u8],
        actual_rgba: &[u8],
        width: u32,
        height: u32,
    ) -> Result<VisualDiffReport, VisualDiffError> {
        self.config.validate()?;
        let (w, h, byte_len) = validate_buffers(expected_rgba, actual_rgba, width, height)?;

        if self.config.emit_diff_rgba {
            let mut diff_rgba = vec![0u8; byte_len];
            let mut report = self.compare_rgba_inner(
                expected_rgba,
                actual_rgba,
                w,
                h,
                width,
                height,
                Some(&mut diff_rgba),
            );
            report.diff_rgba = Some(diff_rgba);
            Ok(report)
        } else {
            Ok(self.compare_rgba_inner(expected_rgba, actual_rgba, w, h, width, height, None))
        }
    }

    /// Compares two equal-sized RGBA8 buffers, optionally writing the RGBA8 diff visualization
    /// into caller-supplied `diff_rgba_out` (without populating `report.diff_rgba`).
    pub fn compare_rgba_into(
        &self,
        expected_rgba: &[u8],
        actual_rgba: &[u8],
        width: u32,
        height: u32,
        diff_rgba_out: Option<&mut [u8]>,
    ) -> Result<VisualDiffReport, VisualDiffError> {
        self.config.validate()?;
        let (w, h, byte_len) = validate_buffers(expected_rgba, actual_rgba, width, height)?;
        if let Some(ref out) = diff_rgba_out
            && out.len() != byte_len
        {
            return Err(VisualDiffError::BufferLengthMismatch {
                label: "diff_rgba_out",
                expected: byte_len,
                actual: out.len(),
            });
        }
        Ok(self.compare_rgba_inner(
            expected_rgba,
            actual_rgba,
            w,
            h,
            width,
            height,
            diff_rgba_out,
        ))
    }

    /// Decodes two PNG byte slices and runs [`VisualDiff::compare_rgba`].
    pub fn compare_png(
        &self,
        expected_png: &[u8],
        actual_png: &[u8],
    ) -> Result<VisualDiffReport, VisualDiffError> {
        let expected = decode_png_to_rgba(expected_png)?;
        let actual = decode_png_to_rgba(actual_png)?;
        if expected.width != actual.width || expected.height != actual.height {
            return Err(VisualDiffError::DimensionMismatch {
                expected_width: expected.width,
                expected_height: expected.height,
                actual_width: actual.width,
                actual_height: actual.height,
            });
        }
        self.compare_rgba(
            &expected.data,
            &actual.data,
            expected.width,
            expected.height,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn compare_rgba_inner(
        &self,
        expected_rgba: &[u8],
        actual_rgba: &[u8],
        w: usize,
        h: usize,
        width: u32,
        height: u32,
        diff_rgba_out: Option<&mut [u8]>,
    ) -> VisualDiffReport {
        let a = expected_rgba.as_chunks::<4>().0;
        let b = actual_rgba.as_chunks::<4>().0;

        let diff_res = diff_oklab_aa_runs(a, b, w, h, &self.config, diff_rgba_out);
        let ssim = compute_ssim_8x8(a, b, w, h);
        let bounding_boxes = runs_to_bboxes(&diff_res.row_ranges, &diff_res.flat_runs);
        let diff_pixels = diff_res.diff;
        let aa_pixels = diff_res.aa;

        let total_pixels = (w as u64) * (h as u64);
        let mismatch_ratio = diff_pixels as f64 / total_pixels as f64;
        let mismatch_percent = mismatch_ratio * 100.0;

        VisualDiffReport {
            width,
            height,
            total_pixels,
            diff_pixels,
            aa_pixels,
            mismatch_ratio,
            mismatch_percent,
            ssim,
            bounding_boxes,
            diff_rgba: None,
        }
    }
}

fn validate_buffers(
    expected_rgba: &[u8],
    actual_rgba: &[u8],
    width: u32,
    height: u32,
) -> Result<(usize, usize, usize), VisualDiffError> {
    validate_image_dimensions(width, height)?;
    let w = width as usize;
    let h = height as usize;
    let byte_len = w
        .checked_mul(h)
        .and_then(|p| p.checked_mul(4))
        .ok_or(VisualDiffError::InvalidDimensions { width, height })?;
    if expected_rgba.len() != byte_len {
        return Err(VisualDiffError::BufferLengthMismatch {
            label: "expected_rgba",
            expected: byte_len,
            actual: expected_rgba.len(),
        });
    }
    if actual_rgba.len() != byte_len {
        return Err(VisualDiffError::BufferLengthMismatch {
            label: "actual_rgba",
            expected: byte_len,
            actual: actual_rgba.len(),
        });
    }
    Ok((w, h, byte_len))
}

#[inline(always)]
fn write_pixel(out: &mut [u8], pos4: usize, rgb: [u8; 3]) {
    out[pos4] = rgb[0];
    out[pos4 + 1] = rgb[1];
    out[pos4 + 2] = rgb[2];
    out[pos4 + 3] = 255;
}

#[inline(always)]
fn write_gray_pixel(out: &mut [u8], pos4: usize, px: [u8; 4], alpha: f64) {
    let luma = px[0] as f64 * 0.29889531 + px[1] as f64 * 0.58662247 + px[2] as f64 * 0.11448223;
    let scale = if px[3] == 255 {
        alpha
    } else {
        alpha * (px[3] as f64) * (1.0 / 255.0)
    };
    let val = (255.0 + (luma - 255.0) * scale).round().clamp(0.0, 255.0) as u8;
    out[pos4] = val;
    out[pos4 + 1] = val;
    out[pos4 + 2] = val;
    out[pos4 + 3] = 255;
}

#[inline(always)]
fn draw_gray_row(out_row: &mut [u8], row_px: &[[u8; 4]], alpha: f64, diff_mask: bool) {
    if diff_mask {
        out_row.fill(0);
        return;
    }
    for (i, &px) in row_px.iter().enumerate() {
        write_gray_pixel(out_row, i * 4, px, alpha);
    }
}

struct DiffContext<'a> {
    a: &'a [[u8; 4]],
    b: &'a [[u8; 4]],
    width: usize,
    height: usize,
    luts: &'a OklabLuts,
    cfg: &'a VisualDiffConfig,
    alt_color: [u8; 3],
}

struct RowState<'r> {
    diff_local: u64,
    aa_local: u64,
    runs: &'r mut Vec<(u32, u32)>,
    in_run: bool,
    run_start: u32,
}

impl<'r> RowState<'r> {
    fn new(runs: &'r mut Vec<(u32, u32)>) -> Self {
        Self {
            diff_local: 0,
            aa_local: 0,
            runs,
            in_run: false,
            run_start: 0,
        }
    }

    #[inline(always)]
    fn close_run(&mut self, end_x: u32) {
        if self.in_run {
            self.runs.push((self.run_start, end_x));
            self.in_run = false;
        }
    }

    #[inline(always)]
    fn step_pixel(
        &mut self,
        ctx: &DiffContext<'_>,
        cx: usize,
        y: usize,
        cache: &mut OklabCache,
        out_row: &mut [u8],
    ) {
        let idx = y * ctx.width + cx;
        let p1 = ctx.a[idx];
        let p2 = ctx.b[idx];
        let delta = if p1 == p2 {
            0
        } else {
            color_delta_v8(
                ctx.luts,
                cache,
                p1,
                p2,
                idx,
                ctx.cfg.checkerboard,
                ctx.cfg.threshold,
            )
        };
        if delta == 0 {
            self.close_run(cx as u32);
            let pos4 = cx * 4;
            if ctx.cfg.diff_mask {
                out_row[pos4..pos4 + 4].fill(0);
            } else {
                write_gray_pixel(out_row, pos4, p1, ctx.cfg.alpha);
            }
            return;
        }

        let excluded_aa = !ctx.cfg.include_aa
            && (is_antialiased(cx, y, ctx.width, ctx.height, ctx.a, ctx.b)
                || is_antialiased(cx, y, ctx.width, ctx.height, ctx.b, ctx.a));
        if excluded_aa {
            self.aa_local += 1;
            self.close_run(cx as u32);
            let pos4 = cx * 4;
            if ctx.cfg.diff_mask {
                out_row[pos4..pos4 + 4].fill(0);
            } else {
                write_pixel(out_row, pos4, ctx.cfg.aa_color);
            }
        } else {
            self.diff_local += 1;
            if !self.in_run {
                self.run_start = cx as u32;
                self.in_run = true;
            }
            let col = if delta < 0 {
                ctx.alt_color
            } else {
                ctx.cfg.diff_color
            };
            write_pixel(out_row, cx * 4, col);
        }
    }
}

fn process_diff_row_metrics(
    ctx: &DiffContext<'_>,
    y: usize,
    cache: &mut OklabCache,
    runs: &mut Vec<(u32, u32)>,
) -> (u64, u64) {
    let row = y * ctx.width;
    let ra = &ctx.a[row..row + ctx.width];
    let rb = &ctx.b[row..row + ctx.width];
    if ra == rb {
        return (0, 0);
    }

    let mut diff_local = 0u64;
    let mut aa_local = 0u64;
    let mut in_run = false;
    let mut run_start = 0u32;
    let mut x = 0usize;

    while x + 8 <= ctx.width {
        if ra[x..x + 8] == rb[x..x + 8] {
            if in_run {
                runs.push((run_start, x as u32));
                in_run = false;
            }
            x += 8;
            continue;
        }
        for dx in 0..8 {
            let cx = x + dx;
            let p1 = ra[cx];
            let p2 = rb[cx];
            if p1 != p2
                && color_delta_v8(
                    ctx.luts,
                    cache,
                    p1,
                    p2,
                    row + cx,
                    ctx.cfg.checkerboard,
                    ctx.cfg.threshold,
                ) != 0
            {
                let excluded_aa = !ctx.cfg.include_aa
                    && (is_antialiased(cx, y, ctx.width, ctx.height, ctx.a, ctx.b)
                        || is_antialiased(cx, y, ctx.width, ctx.height, ctx.b, ctx.a));
                if excluded_aa {
                    aa_local += 1;
                    if in_run {
                        runs.push((run_start, cx as u32));
                        in_run = false;
                    }
                } else {
                    diff_local += 1;
                    if !in_run {
                        run_start = cx as u32;
                        in_run = true;
                    }
                }
            } else if in_run {
                runs.push((run_start, cx as u32));
                in_run = false;
            }
        }
        x += 8;
    }

    while x < ctx.width {
        let p1 = ra[x];
        let p2 = rb[x];
        if p1 != p2
            && color_delta_v8(
                ctx.luts,
                cache,
                p1,
                p2,
                row + x,
                ctx.cfg.checkerboard,
                ctx.cfg.threshold,
            ) != 0
        {
            let excluded_aa = !ctx.cfg.include_aa
                && (is_antialiased(x, y, ctx.width, ctx.height, ctx.a, ctx.b)
                    || is_antialiased(x, y, ctx.width, ctx.height, ctx.b, ctx.a));
            if excluded_aa {
                aa_local += 1;
                if in_run {
                    runs.push((run_start, x as u32));
                    in_run = false;
                }
            } else {
                diff_local += 1;
                if !in_run {
                    run_start = x as u32;
                    in_run = true;
                }
            }
        } else if in_run {
            runs.push((run_start, x as u32));
            in_run = false;
        }
        x += 1;
    }
    if in_run {
        runs.push((run_start, ctx.width as u32));
    }
    (diff_local, aa_local)
}

fn process_diff_row_with_out(
    ctx: &DiffContext<'_>,
    y: usize,
    cache: &mut OklabCache,
    out_row: &mut [u8],
    runs: &mut Vec<(u32, u32)>,
) -> (u64, u64) {
    let row = y * ctx.width;
    let ra = &ctx.a[row..row + ctx.width];
    let rb = &ctx.b[row..row + ctx.width];
    if ra == rb {
        draw_gray_row(out_row, ra, ctx.cfg.alpha, ctx.cfg.diff_mask);
        return (0, 0);
    }

    let mut st = RowState::new(runs);
    let mut x = 0usize;

    while x + 8 <= ctx.width {
        if ra[x..x + 8] == rb[x..x + 8] {
            st.close_run(x as u32);
            draw_gray_row(
                &mut out_row[x * 4..(x + 8) * 4],
                &ra[x..x + 8],
                ctx.cfg.alpha,
                ctx.cfg.diff_mask,
            );
            x += 8;
            continue;
        }
        for dx in 0..8 {
            let cx = x + dx;
            st.step_pixel(ctx, cx, y, cache, out_row);
        }
        x += 8;
    }

    while x < ctx.width {
        st.step_pixel(ctx, x, y, cache, out_row);
        x += 1;
    }
    st.close_run(ctx.width as u32);
    (st.diff_local, st.aa_local)
}

struct BandResult {
    diff: u64,
    aa: u64,
    row_lens: Vec<usize>,
    runs: Vec<(u32, u32)>,
}

struct DiffRuns {
    diff: u64,
    aa: u64,
    row_ranges: Vec<(usize, usize)>,
    flat_runs: Vec<(u32, u32)>,
}

fn diff_oklab_aa_runs(
    a: &[[u8; 4]],
    b: &[[u8; 4]],
    width: usize,
    height: usize,
    cfg: &VisualDiffConfig,
    diff_rgba_out: Option<&mut [u8]>,
) -> DiffRuns {
    const BAND_ROWS: usize = 16;

    let ctx = DiffContext {
        a,
        b,
        width,
        height,
        luts: luts(),
        cfg,
        alt_color: cfg.diff_color_alt.unwrap_or(cfg.diff_color),
    };

    let bands: Vec<BandResult> = match diff_rgba_out {
        Some(out_buf) => {
            let band_bytes = width * 4 * BAND_ROWS;
            out_buf
                .par_chunks_mut(band_bytes)
                .enumerate()
                .map(|(band_idx, band_buf)| {
                    let y0 = band_idx * BAND_ROWS;
                    let y1 = (y0 + BAND_ROWS).min(height);
                    with_oklab_cache(|cache| {
                        let mut diff = 0u64;
                        let mut aa = 0u64;
                        let mut row_lens = Vec::with_capacity(y1 - y0);
                        let mut runs = Vec::new();
                        for (dy, out_row) in band_buf.chunks_exact_mut(width * 4).enumerate() {
                            let before = runs.len();
                            let (d, a_cnt) =
                                process_diff_row_with_out(&ctx, y0 + dy, cache, out_row, &mut runs);
                            diff += d;
                            aa += a_cnt;
                            row_lens.push(runs.len() - before);
                        }
                        BandResult {
                            diff,
                            aa,
                            row_lens,
                            runs,
                        }
                    })
                })
                .collect()
        }
        None => {
            let num_bands = height.div_ceil(BAND_ROWS);
            (0..num_bands)
                .into_par_iter()
                .map(|band_idx| {
                    let y0 = band_idx * BAND_ROWS;
                    let y1 = (y0 + BAND_ROWS).min(height);
                    with_oklab_cache(|cache| {
                        let mut diff = 0u64;
                        let mut aa = 0u64;
                        let mut row_lens = Vec::with_capacity(y1 - y0);
                        let mut runs = Vec::new();
                        for y in y0..y1 {
                            let before = runs.len();
                            let (d, a_cnt) = process_diff_row_metrics(&ctx, y, cache, &mut runs);
                            diff += d;
                            aa += a_cnt;
                            row_lens.push(runs.len() - before);
                        }
                        BandResult {
                            diff,
                            aa,
                            row_lens,
                            runs,
                        }
                    })
                })
                .collect()
        }
    };

    let mut total_diff = 0u64;
    let mut total_aa = 0u64;
    let total_runs: usize = bands.iter().map(|b| b.runs.len()).sum();
    let mut row_ranges = Vec::with_capacity(height);
    let mut flat_runs = Vec::with_capacity(total_runs);
    for band in bands {
        total_diff += band.diff;
        total_aa += band.aa;
        let mut cursor = flat_runs.len();
        for len in band.row_lens {
            row_ranges.push((cursor, cursor + len));
            cursor += len;
        }
        flat_runs.extend_from_slice(&band.runs);
    }
    DiffRuns {
        diff: total_diff,
        aa: total_aa,
        row_ranges,
        flat_runs,
    }
}
