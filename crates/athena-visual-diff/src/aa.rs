#[inline(always)]
fn brightness_delta(px: [u8; 4], r1: i32, g1: i32, b1: i32, a1: i32) -> f64 {
    let r2 = px[0] as i32;
    let g2 = px[1] as i32;
    let b2 = px[2] as i32;
    let a2 = px[3] as i32;
    let dr = r1 - r2;
    let dg = g1 - g2;
    let db = b1 - b2;
    let da = a1 - a2;
    if (dr | dg | db | da) == 0 {
        return 0.0;
    }
    if a1 < 255 || a2 < 255 {
        let drf = (r1 * a1 - r2 * a2 - 255 * da) as f64 / 255.0;
        let dgf = (g1 * a1 - g2 * a2 - 255 * da) as f64 / 255.0;
        let dbf = (b1 * a1 - b2 * a2 - 255 * da) as f64 / 255.0;
        let d = drf * 0.29889531 + dgf * 0.58662247 + dbf * 0.11448223;
        if d == 0.0 && da != 0 {
            return (da as f64) * 0.5;
        }
        return d;
    }
    (dr as f64) * 0.29889531 + (dg as f64) * 0.58662247 + (db as f64) * 0.11448223
}

#[inline(always)]
fn has_many_siblings(img: &[[u8; 4]], x1: usize, y1: usize, width: usize, height: usize) -> bool {
    let pos1 = y1 * width + x1;
    let val = img[pos1];
    if x1 > 0 && x1 < width - 1 && y1 > 0 && y1 < height - 1 {
        let cnt = u32::from(val == img[pos1 - width - 1])
            + u32::from(val == img[pos1 - 1])
            + u32::from(val == img[pos1 + width - 1])
            + u32::from(val == img[pos1 - width])
            + u32::from(val == img[pos1 + width])
            + u32::from(val == img[pos1 - width + 1])
            + u32::from(val == img[pos1 + 1])
            + u32::from(val == img[pos1 + width + 1]);
        return cnt > 2;
    }
    let x0 = x1.saturating_sub(1);
    let y0 = y1.saturating_sub(1);
    let x2 = (x1 + 1).min(width - 1);
    let y2 = (y1 + 1).min(height - 1);
    let mut zeroes = if x1 == x0 || x1 == x2 || y1 == y0 || y1 == y2 {
        1u32
    } else {
        0u32
    };
    for x in x0..=x2 {
        let mut pos = y0 * width + x;
        for y in y0..=y2 {
            if !(x == x1 && y == y1) && val == img[pos] {
                zeroes += 1;
                if zeroes > 2 {
                    return true;
                }
            }
            pos += width;
        }
    }
    false
}

/// Checks if pixel `(x1, y1)` is part of anti-aliasing in `a` against `b`,
/// matching `mapbox/pixelmatch` v8.0.0 3×3 neighborhood slope semantics.
#[inline]
pub(crate) fn is_antialiased(
    x1: usize,
    y1: usize,
    width: usize,
    height: usize,
    a: &[[u8; 4]],
    b: &[[u8; 4]],
) -> bool {
    let x0 = x1.saturating_sub(1);
    let y0 = y1.saturating_sub(1);
    let x2 = (x1 + 1).min(width - 1);
    let y2 = (y1 + 1).min(height - 1);
    let center = a[y1 * width + x1];
    let r1 = center[0] as i32;
    let g1 = center[1] as i32;
    let b1 = center[2] as i32;
    let a1 = center[3] as i32;

    let mut zeroes = if x1 == x0 || x1 == x2 || y1 == y0 || y1 == y2 {
        1u32
    } else {
        0u32
    };
    let mut min = 0.0f64;
    let mut max = 0.0f64;
    let mut min_x = 0usize;
    let mut min_y = 0usize;
    let mut max_x = 0usize;
    let mut max_y = 0usize;

    for x in x0..=x2 {
        let mut m = y0 * width + x;
        for y in y0..=y2 {
            if !(x == x1 && y == y1) {
                let delta = brightness_delta(a[m], r1, g1, b1, a1);
                if delta == 0.0 {
                    zeroes += 1;
                    if zeroes > 2 {
                        return false;
                    }
                } else if delta < min {
                    min = delta;
                    min_x = x;
                    min_y = y;
                } else if delta > max {
                    max = delta;
                    max_x = x;
                    max_y = y;
                }
            }
            m += width;
        }
    }
    if min == 0.0 || max == 0.0 {
        return false;
    }
    (has_many_siblings(a, min_x, min_y, width, height)
        && has_many_siblings(b, min_x, min_y, width, height))
        || (has_many_siblings(a, max_x, max_y, width, height)
            && has_many_siblings(b, max_x, max_y, width, height))
}
