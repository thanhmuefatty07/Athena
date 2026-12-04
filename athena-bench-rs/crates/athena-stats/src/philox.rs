#![forbid(unsafe_code)]

//! Stateless bit-exact Philox4x32-10 counter-based PRNG matching `stats_v5.py`.
//!
//! Because every draw is a pure function of `(seed, step, substream, draw)`,
//! parallel `rayon` loops produce bit-for-bit identical outputs regardless of
//! thread count or scheduling order.

/// Standard Philox4x32 multiplier M0 (Salmon et al., SC '11).
pub const PHILOX_M0: u64 = 0xD251_1F53;
/// Standard Philox4x32 multiplier M1 (Salmon et al., SC '11).
pub const PHILOX_M1: u64 = 0xCD9E_8D57;
/// Standard Philox4x32 Weyl bump W0.
pub const PHILOX_W0: u32 = 0x9E37_79B9;
/// Standard Philox4x32 Weyl bump W1.
pub const PHILOX_W1: u32 = 0xBB67_AE85;

/// Default canonical seed aligned with Athena-CloudBench v5/v6.
pub const DEFAULT_SEED: u64 = 20_261_111;

/// Compute one 4x32-bit Philox4x32-10 output quad bit-for-bit identically to
/// `cloud_experiments/stats_v5.py::philox_4x32_10_quad`.
#[inline]
#[must_use]
pub fn philox_4x32_10_quad(seed: u64, step: u64, substream: u32, draw: u32) -> [u32; 4] {
    let mut c0 = step as u32;
    let mut c1 = (step >> 32) as u32;
    let mut c2 = substream;
    let mut c3 = draw;
    let mut k0 = seed as u32;
    let mut k1 = (seed >> 32) as u32;

    for _ in 0..10 {
        let prod0 = PHILOX_M0.wrapping_mul(u64::from(c0));
        let prod1 = PHILOX_M1.wrapping_mul(u64::from(c2));
        let hi0 = (prod0 >> 32) as u32;
        let lo0 = prod0 as u32;
        let hi1 = (prod1 >> 32) as u32;
        let lo1 = prod1 as u32;

        c0 = hi1 ^ c1 ^ k0;
        c1 = lo1;
        c2 = hi0 ^ c3 ^ k1;
        c3 = lo0;

        k0 = k0.wrapping_add(PHILOX_W0);
        k1 = k1.wrapping_add(PHILOX_W1);
    }

    [c0, c1, c2, c3]
}

/// Map a uniform 32-bit word into `[0, bound)` via exact fixed-point multiply-shift,
/// matching `((word as u64 * bound as u64) >> 32)` in `stats_v5.py`.
#[inline]
#[must_use]
pub fn word_to_index(word: u32, bound: usize) -> usize {
    debug_assert!(bound > 0);
    ((u64::from(word).wrapping_mul(bound as u64)) >> 32) as usize
}

/// Map a uniform 32-bit word into the open interval `(0.0, 1.0)`.
#[inline]
#[must_use]
pub fn word_to_open01(word: u32) -> f64 {
    (f64::from(word) + 0.5) / 4_294_967_296.0
}

/// Map a pair of 32-bit words into a high-resolution 53-bit uniform float in `(0.0, 1.0)`.
#[inline]
#[must_use]
pub fn words_to_open01_f64(w0: u32, w1: u32) -> f64 {
    let bits53 = ((u64::from(w0) << 21) ^ u64::from(w1 >> 11)) & ((1u64 << 53) - 1);
    (bits53 as f64 + 0.5) / ((1u64 << 53) as f64)
}

/// Deterministic sequential cursor over a Philox4x32-10 `(seed, substream, draw)` lane.
#[derive(Debug, Clone)]
pub struct PhiloxRng {
    seed: u64,
    substream: u32,
    draw: u32,
    step: u64,
    buf: [u32; 4],
    pos: usize,
}

impl PhiloxRng {
    /// Create a new Philox stream positioned at `step = 0`.
    #[must_use]
    pub fn new(seed: u64, substream: u32, draw: u32) -> Self {
        Self {
            seed,
            substream,
            draw,
            step: 0,
            buf: [0; 4],
            pos: 4,
        }
    }

    /// Return the next 32-bit uniform word.
    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        if self.pos >= 4 {
            self.buf = philox_4x32_10_quad(self.seed, self.step, self.substream, self.draw);
            self.step = self.step.wrapping_add(1);
            self.pos = 0;
        }
        let w = self.buf[self.pos];
        self.pos += 1;
        w
    }

    /// Return a uniform index in `[0, bound)`.
    #[inline]
    pub fn next_index(&mut self, bound: usize) -> usize {
        word_to_index(self.next_u32(), bound)
    }

    /// Return a 53-bit uniform float in `(0.0, 1.0)`.
    #[inline]
    pub fn next_f64(&mut self) -> f64 {
        let w0 = self.next_u32();
        let w1 = self.next_u32();
        words_to_open01_f64(w0, w1)
    }

    /// Return a pair of independent `N(0, 1)` standard normal draws via Box-Muller.
    #[inline]
    pub fn next_normal_pair(&mut self) -> (f64, f64) {
        let u1 = self.next_f64();
        let u2 = self.next_f64();
        let r = (-2.0 * u1.ln()).sqrt();
        let theta = std::f64::consts::TAU * u2;
        (r * theta.cos(), r * theta.sin())
    }

    /// Fisher-Yates shuffle in place using this deterministic stream.
    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.next_index(i + 1);
            slice.swap(i, j);
        }
    }
}
