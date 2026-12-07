use std::cell::RefCell;
use std::sync::OnceLock;

const CBRT_N: usize = 4096;
const CBRT_EXACT: usize = 8;
const TOE_K1: f64 = 0.206;
const TOE_K2: f64 = 0.03;
const TOE_K3: f64 = (1.0 + TOE_K1) / (1.0 + TOE_K2);

const OKLAB_CACHE_BITS: u32 = 12;
const OKLAB_CACHE_SHIFT: u32 = 32 - OKLAB_CACHE_BITS;
const OKLAB_CACHE_SIZE: usize = 1 << OKLAB_CACHE_BITS;

/// Precomputed lookup tables for sRGB -> linear -> LMS -> OKLab conversions
/// matching `mapbox/pixelmatch` v8.0.0.
pub(crate) struct OklabLuts {
    lin: [f64; 257],
    l_r: [f64; 256],
    l_g: [f64; 256],
    l_b: [f64; 256],
    m_r: [f64; 256],
    m_g: [f64; 256],
    m_b: [f64; 256],
    s_r: [f64; 256],
    s_g: [f64; 256],
    s_b: [f64; 256],
    cbrt: Vec<f64>,
}

pub(crate) fn luts() -> &'static OklabLuts {
    static LUTS: OnceLock<OklabLuts> = OnceLock::new();
    LUTS.get_or_init(|| {
        let mut lin = [0.0f64; 257];
        for (i, slot) in lin[..256].iter_mut().enumerate() {
            let c = (i as f64) / 255.0;
            *slot = if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            };
        }
        lin[256] = lin[255];

        let mut l_r = [0.0; 256];
        let mut l_g = [0.0; 256];
        let mut l_b = [0.0; 256];
        let mut m_r = [0.0; 256];
        let mut m_g = [0.0; 256];
        let mut m_b = [0.0; 256];
        let mut s_r = [0.0; 256];
        let mut s_g = [0.0; 256];
        let mut s_b = [0.0; 256];
        for i in 0..256 {
            let lr = lin[i];
            l_r[i] = 0.4122214708 * lr;
            m_r[i] = 0.2119034982 * lr;
            s_r[i] = 0.0883024619 * lr;
            l_g[i] = 0.5363325363 * lr;
            m_g[i] = 0.6806995451 * lr;
            s_g[i] = 0.2817188376 * lr;
            l_b[i] = 0.0514459929 * lr;
            m_b[i] = 0.1073969566 * lr;
            s_b[i] = 0.6299787005 * lr;
        }
        let mut cbrt = Vec::with_capacity(CBRT_N + 2);
        for i in 0..=(CBRT_N + 1) {
            cbrt.push(((i as f64) / (CBRT_N as f64)).cbrt());
        }
        OklabLuts {
            lin,
            l_r,
            l_g,
            l_b,
            m_r,
            m_g,
            m_b,
            s_r,
            s_g,
            s_b,
            cbrt,
        }
    })
}

/// Direct-mapped per-thread cache mapping opaque RGB24 -> `[l_cbrt, m_cbrt, s_cbrt, Lr]`.
pub(crate) struct OklabCache {
    keys: Vec<u32>,
    vals: Vec<[f64; 4]>,
}

impl OklabCache {
    fn new() -> Self {
        Self {
            keys: vec![0u32; OKLAB_CACHE_SIZE],
            vals: vec![[0.0; 4]; OKLAB_CACHE_SIZE],
        }
    }

    #[inline(always)]
    fn get_or_compute(&mut self, luts: &OklabLuts, r: usize, g: usize, b: usize) -> [f64; 4] {
        let key = ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
        let slot = (key.wrapping_mul(0x9e37_79b1) >> OKLAB_CACHE_SHIFT) as usize;
        let stored = key + 1;
        if self.keys[slot] == stored {
            return self.vals[slot];
        }
        let l = cbrt_lut(luts, luts.l_r[r] + luts.l_g[g] + luts.l_b[b]);
        let m = cbrt_lut(luts, luts.m_r[r] + luts.m_g[g] + luts.m_b[b]);
        let s = cbrt_lut(luts, luts.s_r[r] + luts.s_g[g] + luts.s_b[b]);
        let lr = lightness(l, m, s);
        let val = [l, m, s, lr];
        self.keys[slot] = stored;
        self.vals[slot] = val;
        val
    }
}

thread_local! {
    static TL_OKLAB_CACHE: RefCell<OklabCache> = RefCell::new(OklabCache::new());
}

pub(crate) fn with_oklab_cache<R>(f: impl FnOnce(&mut OklabCache) -> R) -> R {
    TL_OKLAB_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        f(&mut cache)
    })
}

#[inline(always)]
fn lin_lut(l: &OklabLuts, x: f64) -> f64 {
    let clamped = x.clamp(0.0, 255.0);
    let i = clamped as usize;
    l.lin[i] + (l.lin[i + 1] - l.lin[i]) * (clamped - i as f64)
}

#[inline(always)]
fn cbrt_lut(l: &OklabLuts, x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    let t = x * (CBRT_N as f64);
    let i = t as usize;
    if i < CBRT_EXACT || i + 1 >= l.cbrt.len() {
        return x.cbrt();
    }
    l.cbrt[i] + (l.cbrt[i + 1] - l.cbrt[i]) * (t - i as f64)
}

/// Toe-corrected OKLab lightness `Lr` from cube-rooted LMS values.
#[inline(always)]
fn lightness(l: f64, m: f64, s: f64) -> f64 {
    let cap_l = 0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * s;
    let x = TOE_K3 * cap_l - TOE_K1;
    0.5 * (x + (x * x + 4.0 * TOE_K2 * TOE_K3 * cap_l).sqrt())
}

#[inline(always)]
fn oklab_hyab_delta(d_lr: f64, dl: f64, dm: f64, ds: f64, max_delta: f64) -> i8 {
    let rest = max_delta - d_lr.abs();
    if rest >= 0.0 {
        let da = 1.9779984951 * dl - 2.4285922050 * dm + 0.4505937099 * ds;
        let db = 0.0259040371 * dl + 0.7827717662 * dm - 0.8086757660 * ds;
        if da * da + db * db <= rest * rest {
            return 0;
        }
    }
    if d_lr > 0.0 { -1 } else { 1 }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn color_delta_v8_opaque(
    luts: &OklabLuts,
    cache: &mut OklabCache,
    r1: usize,
    g1: usize,
    b1: usize,
    r2: usize,
    g2: usize,
    b2: usize,
    max_delta: f64,
) -> i8 {
    let [l1, m1, s1, lr1] = cache.get_or_compute(luts, r1, g1, b1);
    let [l2, m2, s2, lr2] = cache.get_or_compute(luts, r2, g2, b2);
    oklab_hyab_delta(lr1 - lr2, l1 - l2, m1 - m2, s1 - s2, max_delta)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn color_delta_v8_transparent(
    luts: &OklabLuts,
    r1: u8,
    g1: u8,
    b1: u8,
    a1: u8,
    r2: u8,
    g2: u8,
    b2: u8,
    a2: u8,
    pixel_idx: usize,
    checkerboard: bool,
    max_delta: f64,
) -> i8 {
    let (rb, gb, bb) = if checkerboard {
        let h = (pixel_idx as u32).wrapping_mul(0x9e37_79b1);
        (
            (48 + 159 * (h >> 31)) as f64,
            (48 + 159 * ((h >> 30) & 1)) as f64,
            (48 + 159 * ((h >> 29) & 1)) as f64,
        )
    } else {
        (255.0, 255.0, 255.0)
    };
    let a1f = a1 as f64;
    let a2f = a2 as f64;
    let r1 = (r1 as f64 * a1f + rb * (255.0 - a1f)) / 255.0;
    let g1 = (g1 as f64 * a1f + gb * (255.0 - a1f)) / 255.0;
    let b1 = (b1 as f64 * a1f + bb * (255.0 - a1f)) / 255.0;
    let r2 = (r2 as f64 * a2f + rb * (255.0 - a2f)) / 255.0;
    let g2 = (g2 as f64 * a2f + gb * (255.0 - a2f)) / 255.0;
    let b2 = (b2 as f64 * a2f + bb * (255.0 - a2f)) / 255.0;

    let lr1 = lin_lut(luts, r1);
    let lg1 = lin_lut(luts, g1);
    let lb1 = lin_lut(luts, b1);
    let lr2 = lin_lut(luts, r2);
    let lg2 = lin_lut(luts, g2);
    let lb2 = lin_lut(luts, b2);

    let l1 = cbrt_lut(
        luts,
        0.4122214708 * lr1 + 0.5363325363 * lg1 + 0.0514459929 * lb1,
    );
    let m1 = cbrt_lut(
        luts,
        0.2119034982 * lr1 + 0.6806995451 * lg1 + 0.1073969566 * lb1,
    );
    let s1 = cbrt_lut(
        luts,
        0.0883024619 * lr1 + 0.2817188376 * lg1 + 0.6299787005 * lb1,
    );
    let l2 = cbrt_lut(
        luts,
        0.4122214708 * lr2 + 0.5363325363 * lg2 + 0.0514459929 * lb2,
    );
    let m2 = cbrt_lut(
        luts,
        0.2119034982 * lr2 + 0.6806995451 * lg2 + 0.1073969566 * lb2,
    );
    let s2 = cbrt_lut(
        luts,
        0.0883024619 * lr2 + 0.2817188376 * lg2 + 0.6299787005 * lb2,
    );
    let cap_lr1 = lightness(l1, m1, s1);
    let cap_lr2 = lightness(l2, m2, s2);

    oklab_hyab_delta(cap_lr1 - cap_lr2, l1 - l2, m1 - m2, s1 - s2, max_delta)
}

/// Evaluates whether two RGBA8 pixels `[r, g, b, a]`
/// exceed `max_delta` under OKLab HyAB distance.
///
/// Returns `0` if within threshold, `-1` if `p2` is darker (`Lr1 > Lr2`), or `1` otherwise.
#[inline(always)]
pub(crate) fn color_delta_v8(
    luts: &OklabLuts,
    cache: &mut OklabCache,
    p1: [u8; 4],
    p2: [u8; 4],
    pixel_idx: usize,
    checkerboard: bool,
    max_delta: f64,
) -> i8 {
    let [r1, g1, b1, a1] = p1;
    let [r2, g2, b2, a2] = p2;
    if a1 == 255 && a2 == 255 {
        color_delta_v8_opaque(
            luts,
            cache,
            r1 as usize,
            g1 as usize,
            b1 as usize,
            r2 as usize,
            g2 as usize,
            b2 as usize,
            max_delta,
        )
    } else {
        color_delta_v8_transparent(
            luts,
            r1,
            g1,
            b1,
            a1,
            r2,
            g2,
            b2,
            a2,
            pixel_idx,
            checkerboard,
            max_delta,
        )
    }
}

/// Converts an opaque sRGB triple `[r, g, b]` into toe-corrected OKLab `(Lr, a, b)`.
pub fn srgb_to_oklab(r: u8, g: u8, b: u8) -> (f64, f64, f64) {
    let luts = luts();
    let ri = r as usize;
    let gi = g as usize;
    let bi = b as usize;
    let l = (luts.l_r[ri] + luts.l_g[gi] + luts.l_b[bi]).cbrt();
    let m = (luts.m_r[ri] + luts.m_g[gi] + luts.m_b[bi]).cbrt();
    let s = (luts.s_r[ri] + luts.s_g[gi] + luts.s_b[bi]).cbrt();
    let lr = lightness(l, m, s);
    let a = 1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * s;
    let b_ch = 0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * s;
    (lr, a, b_ch)
}

/// Computes the exact OKLab HyAB perceptual distance `|Lr1 - Lr2| + sqrt((a1 - a2)^2 + (b1 - b2)^2)`.
pub fn oklab_hyab_distance(rgb1: [u8; 3], rgb2: [u8; 3]) -> f64 {
    let (l1, a1, b1) = srgb_to_oklab(rgb1[0], rgb1[1], rgb1[2]);
    let (l2, a2, b2) = srgb_to_oklab(rgb2[0], rgb2[1], rgb2[2]);
    (l1 - l2).abs() + ((a1 - a2).powi(2) + (b1 - b2).powi(2)).sqrt()
}
