use rayon::prelude::*;

const C1: f64 = 6.5025; // (0.01 * 255)^2
const C2: f64 = 58.5225; // (0.03 * 255)^2

#[inline(always)]
fn luma_rec601(p: [u8; 4]) -> f64 {
    p[0] as f64 * 0.29889531 + p[1] as f64 * 0.58662247 + p[2] as f64 * 0.11448223
}

#[inline(always)]
fn ssim_tile_8x8(a: &[[u8; 4]], b: &[[u8; 4]], width: usize, x0: usize, y0: usize) -> f64 {
    let mut same = true;
    for dy in 0..8 {
        let off = (y0 + dy) * width + x0;
        if a[off..off + 8] != b[off..off + 8] {
            same = false;
            break;
        }
    }
    if same {
        return 1.0;
    }

    let mut s1 = 0.0f64;
    let mut s2 = 0.0f64;
    let mut s11 = 0.0f64;
    let mut s22 = 0.0f64;
    let mut s12 = 0.0f64;
    for dy in 0..8 {
        let off = (y0 + dy) * width + x0;
        let ra = &a[off..off + 8];
        let rb = &b[off..off + 8];
        for dx in 0..8 {
            let l1 = luma_rec601(ra[dx]);
            let l2 = luma_rec601(rb[dx]);
            s1 += l1;
            s2 += l2;
            s11 += l1 * l1;
            s22 += l2 * l2;
            s12 += l1 * l2;
        }
    }
    let mu1 = s1 * (1.0 / 64.0);
    let mu2 = s2 * (1.0 / 64.0);
    let var1 = (s11 * (1.0 / 64.0) - mu1 * mu1).max(0.0);
    let var2 = (s22 * (1.0 / 64.0) - mu2 * mu2).max(0.0);
    let cov = s12 * (1.0 / 64.0) - mu1 * mu2;
    let num = (2.0 * mu1 * mu2 + C1) * (2.0 * cov + C2);
    let den = (mu1 * mu1 + mu2 * mu2 + C1) * (var1 + var2 + C2);
    num / den
}

/// Computes fast parallel 8×8 windowed luminance SSIM over RGBA8 `[u8; 4]` pixels (`0.0..=1.0`).
///
/// Identical 8×8 tiles short-circuit to `1.0`. For dimensions not divisible by 8 (when `>= 8`),
/// an edge-clamped tile row/column covers remainder pixels; images smaller than 8×8 use a single window.
pub(crate) fn compute_ssim_8x8(a: &[[u8; 4]], b: &[[u8; 4]], width: usize, height: usize) -> f64 {
    if width < 8 || height < 8 {
        if a == b {
            return 1.0;
        }
        let n = (width * height) as f64;
        let inv_n = 1.0 / n;
        let mut s1 = 0.0f64;
        let mut s2 = 0.0f64;
        let mut s11 = 0.0f64;
        let mut s22 = 0.0f64;
        let mut s12 = 0.0f64;
        for (&pa, &pb) in a.iter().zip(b.iter()) {
            let l1 = luma_rec601(pa);
            let l2 = luma_rec601(pb);
            s1 += l1;
            s2 += l2;
            s11 += l1 * l1;
            s22 += l2 * l2;
            s12 += l1 * l2;
        }
        let mu1 = s1 * inv_n;
        let mu2 = s2 * inv_n;
        let var1 = (s11 * inv_n - mu1 * mu1).max(0.0);
        let var2 = (s22 * inv_n - mu2 * mu2).max(0.0);
        let cov = s12 * inv_n - mu1 * mu2;
        let num = (2.0 * mu1 * mu2 + C1) * (2.0 * cov + C2);
        let den = (mu1 * mu1 + mu2 * mu2 + C1) * (var1 + var2 + C2);
        return (num / den).clamp(0.0, 1.0);
    }

    let tiles_x = width / 8;
    let tiles_y = height / 8;
    let has_rem_x = !width.is_multiple_of(8);
    let has_rem_y = !height.is_multiple_of(8);
    let eff_tiles_x = tiles_x + usize::from(has_rem_x);
    let eff_tiles_y = tiles_y + usize::from(has_rem_y);

    let sum: f64 = (0..eff_tiles_y)
        .into_par_iter()
        .map(|ty| {
            let y0 = if ty < tiles_y { ty * 8 } else { height - 8 };
            let mut row_sum = 0.0f64;
            for tx in 0..tiles_x {
                row_sum += ssim_tile_8x8(a, b, width, tx * 8, y0);
            }
            if has_rem_x {
                row_sum += ssim_tile_8x8(a, b, width, width - 8, y0);
            }
            row_sum
        })
        .sum();

    (sum / ((eff_tiles_x * eff_tiles_y) as f64)).clamp(0.0, 1.0)
}
