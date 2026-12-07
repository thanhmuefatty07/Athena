//! Clean-room Apache-2.0 perceptual color, contrast, typography scale,
//! spacing rhythm, touch-target geometry, and layout balance mathematics.

use serde::{Deserialize, Serialize};

/// 8-bit sRGB color with normalized alpha channel (`0.0..=1.0`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Rgba {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: f64,
}

impl Rgba {
    /// Creates an opaque sRGB color.
    #[inline]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 1.0 }
    }

    /// Creates an sRGB color with explicit alpha clamped to `0.0..=1.0`.
    #[inline]
    pub fn from_rgba(r: u8, g: u8, b: u8, a: f64) -> Self {
        Self {
            r,
            g,
            b,
            a: a.clamp(0.0, 1.0),
        }
    }

    /// Formats the color as lowercase `#rrggbb`.
    pub fn to_hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
    }
}

/// Composites a foreground color over a background color using Porter-Duff `source-over`.
#[inline]
pub fn composite_over(fg: Rgba, bg: Rgba) -> Rgba {
    if fg.a >= 1.0 - f64::EPSILON {
        return Rgba::rgb(fg.r, fg.g, fg.b);
    }
    if fg.a <= f64::EPSILON {
        return bg;
    }
    let a = fg.a + bg.a * (1.0 - fg.a);
    if a <= f64::EPSILON {
        return Rgba::from_rgba(0, 0, 0, 0.0);
    }
    let blend = |c_fg: u8, c_bg: u8| -> u8 {
        let v = (f64::from(c_fg) * fg.a + f64::from(c_bg) * bg.a * (1.0 - fg.a)) / a;
        v.round().clamp(0.0, 255.0) as u8
    };
    Rgba::from_rgba(blend(fg.r, bg.r), blend(fg.g, bg.g), blend(fg.b, bg.b), a)
}

/// Converts a single 8-bit sRGB channel (`0..=255`) into linear-light sRGB (`0.0..=1.0`).
#[inline]
pub fn srgb_to_linear(channel: u8) -> f64 {
    let cs = f64::from(channel) / 255.0;
    if cs <= 0.04045 {
        cs / 12.92
    } else {
        ((cs + 0.055) / 1.055).powf(2.4)
    }
}

/// Computes WCAG 2.1 relative luminance (`0.0..=1.0`) for an sRGB color.
#[inline]
pub fn relative_luminance(c: Rgba) -> f64 {
    0.2126 * srgb_to_linear(c.r) + 0.7152 * srgb_to_linear(c.g) + 0.0722 * srgb_to_linear(c.b)
}

/// Computes WCAG 2.1 contrast ratio (`1.0..=21.0`) after compositing `fg` over `bg`.
#[inline]
pub fn wcag_contrast_ratio(fg: Rgba, bg: Rgba) -> f64 {
    let opaque_bg = if bg.a < 1.0 {
        composite_over(bg, Rgba::rgb(255, 255, 255))
    } else {
        bg
    };
    let eff_fg = composite_over(fg, opaque_bg);
    let l_fg = relative_luminance(eff_fg);
    let l_bg = relative_luminance(opaque_bg);
    let (lighter, darker) = if l_fg >= l_bg {
        (l_fg, l_bg)
    } else {
        (l_bg, l_fg)
    };
    (lighter + 0.05) / (darker + 0.05)
}

/// Computes W3C WCAG 3.0 APCA (`0.0.98G-4g`) perceptual lightness contrast `Lc` (`-108.0..=106.0`).
///
/// Positive `Lc` indicates dark text on a light background; negative `Lc` indicates light text on
/// a dark background. Use `lc.abs()` when comparing against thresholds (`>= 45` large, `>= 60` body).
pub fn apca_contrast_lc(text: Rgba, bg: Rgba) -> f64 {
    const MAIN_TRC: f64 = 2.4;
    const S_RCO: f64 = 0.2126729;
    const S_GCO: f64 = 0.7151522;
    const S_BCO: f64 = 0.0721750;
    const NORM_BG: f64 = 0.56;
    const NORM_TXT: f64 = 0.57;
    const REV_BG: f64 = 0.65;
    const REV_TXT: f64 = 0.62;
    const BLK_THRS: f64 = 0.022;
    const BLK_CLMP: f64 = 1.414;
    const SCALE_BOW: f64 = 1.14;
    const SCALE_WOB: f64 = 1.14;
    const LO_BOW_OFFSET: f64 = 0.027;
    const LO_WOB_OFFSET: f64 = 0.027;
    const LO_CLIP: f64 = 0.1;
    const DELTA_Y_MIN: f64 = 0.0005;

    let opaque_bg = if bg.a < 1.0 {
        composite_over(bg, Rgba::rgb(255, 255, 255))
    } else {
        bg
    };
    let eff_txt = composite_over(text, opaque_bg);

    let srgb_to_y = |c: Rgba| -> f64 {
        let r = (f64::from(c.r) / 255.0).powf(MAIN_TRC);
        let g = (f64::from(c.g) / 255.0).powf(MAIN_TRC);
        let b = (f64::from(c.b) / 255.0).powf(MAIN_TRC);
        let y = S_RCO * r + S_GCO * g + S_BCO * b;
        if y < BLK_THRS {
            y + (BLK_THRS - y).powf(BLK_CLMP)
        } else {
            y
        }
    };

    let y_txt = srgb_to_y(eff_txt);
    let y_bg = srgb_to_y(opaque_bg);
    if (y_bg - y_txt).abs() < DELTA_Y_MIN {
        return 0.0;
    }

    let output = if y_bg > y_txt {
        let sapc = (y_bg.powf(NORM_BG) - y_txt.powf(NORM_TXT)) * SCALE_BOW;
        if sapc < LO_CLIP {
            0.0
        } else {
            sapc - LO_BOW_OFFSET
        }
    } else {
        let sapc = (y_bg.powf(REV_BG) - y_txt.powf(REV_TXT)) * SCALE_WOB;
        if sapc > -LO_CLIP {
            0.0
        } else {
            sapc + LO_WOB_OFFSET
        }
    };
    output * 100.0
}

/// Converts an sRGB color into `(hue_deg [0, 360), saturation [0, 1], lightness [0, 1])`.
pub fn rgb_to_hsl(c: Rgba) -> (f64, f64, f64) {
    let r = f64::from(c.r) / 255.0;
    let g = f64::from(c.g) / 255.0;
    let b = f64::from(c.b) / 255.0;
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let l = (max + min) * 0.5;
    let d = max - min;
    if d <= f64::EPSILON {
        return (0.0, 0.0, l);
    }
    let s = if l > 0.5 {
        d / (2.0 - max - min)
    } else {
        d / (max + min)
    };
    let mut h = if (max - r).abs() <= f64::EPSILON {
        (g - b) / d + if g < b { 6.0 } else { 0.0 }
    } else if (max - g).abs() <= f64::EPSILON {
        (b - r) / d + 2.0
    } else {
        (r - g) / d + 4.0
    };
    h *= 60.0;
    (h, s, l)
}

/// Converts HSL (`h` in degrees, `s` and `l` in `0.0..=1.0`) with alpha to [`Rgba`].
pub fn hsl_to_rgba(h_deg: f64, s: f64, l: f64, a: f64) -> Rgba {
    let s = s.clamp(0.0, 1.0);
    let l = l.clamp(0.0, 1.0);
    if s <= f64::EPSILON {
        let v = (l * 255.0).round().clamp(0.0, 255.0) as u8;
        return Rgba::from_rgba(v, v, v, a);
    }
    let h = ((h_deg % 360.0) + 360.0) % 360.0 / 360.0;
    let q = if l < 0.5 {
        l * (1.0 + s)
    } else {
        l + s - l * s
    };
    let p = 2.0 * l - q;
    let hue2rgb = |mut t: f64| -> f64 {
        if t < 0.0 {
            t += 1.0;
        }
        if t > 1.0 {
            t -= 1.0;
        }
        if t < 1.0 / 6.0 {
            p + (q - p) * 6.0 * t
        } else if t < 0.5 {
            q
        } else if t < 2.0 / 3.0 {
            p + (q - p) * (2.0 / 3.0 - t) * 6.0
        } else {
            p
        }
    };
    let r = (hue2rgb(h + 1.0 / 3.0) * 255.0).round().clamp(0.0, 255.0) as u8;
    let g = (hue2rgb(h) * 255.0).round().clamp(0.0, 255.0) as u8;
    let b = (hue2rgb(h - 1.0 / 3.0) * 255.0).round().clamp(0.0, 255.0) as u8;
    Rgba::from_rgba(r, g, b, a)
}

/// Converts an sRGB color into CIE `L*a*b*` (D65 illuminant) for perceptual color distance.
pub fn rgb_to_lab(c: Rgba) -> [f64; 3] {
    let r = srgb_to_linear(c.r);
    let g = srgb_to_linear(c.g);
    let b = srgb_to_linear(c.b);

    let x = (0.4124564 * r + 0.3575761 * g + 0.1804375 * b) / 0.95047;
    let y = 0.2126729 * r + 0.7151522 * g + 0.0721750 * b;
    let z = (0.0193339 * r + 0.1191920 * g + 0.9503041 * b) / 1.08883;

    let f = |t: f64| -> f64 {
        if t > 0.008856 {
            t.cbrt()
        } else {
            7.787 * t + 16.0 / 116.0
        }
    };
    let fx = f(x);
    let fy = f(y);
    let fz = f(z);
    [116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz)]
}

/// Computes CIE76 perceptual color difference `Delta E` between two `L*a*b*` colors.
#[inline]
pub fn delta_e_76(a: [f64; 3], b: [f64; 3]) -> f64 {
    let dl = a[0] - b[0];
    let da = a[1] - b[1];
    let db = a[2] - b[2];
    (dl * dl + da * da + db * db).sqrt()
}

/// Returns `true` when an sRGB color falls in the signature saturated AI purple/indigo/violet band.
pub fn is_ai_purple_indigo(c: Rgba) -> bool {
    if c.a < 0.2 {
        return false;
    }
    let (h, s, l) = rgb_to_hsl(c);
    s >= 0.42 && (0.24..=0.78).contains(&l) && (232.0..=302.0).contains(&h)
}

/// Returns `true` when an sRGB color is an electric neon accent (cyan/magenta/violet/lime glow).
pub fn is_neon_chromatic(c: Rgba) -> bool {
    if c.a < 0.25 {
        return false;
    }
    let (h, s, l) = rgb_to_hsl(c);
    s >= 0.65
        && (0.38..=0.76).contains(&l)
        && ((175.0..=325.0).contains(&h) || (75.0..=155.0).contains(&h))
}

/// Parses a CSS color literal (`#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa`, `rgb()`, `rgba()`, `hsl()`,
/// `hsla()`, or standard CSS named keyword).
pub fn parse_css_color(raw: &str) -> Option<Rgba> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix('#') {
        return parse_hex_color(hex);
    }
    let lower = s.to_ascii_lowercase();
    if let Some(inner) = lower
        .strip_prefix("rgba(")
        .or_else(|| lower.strip_prefix("rgb("))
        .and_then(|rest| rest.strip_suffix(')'))
    {
        return parse_rgb_fn(inner);
    }
    if let Some(inner) = lower
        .strip_prefix("hsla(")
        .or_else(|| lower.strip_prefix("hsl("))
        .and_then(|rest| rest.strip_suffix(')'))
    {
        return parse_hsl_fn(inner);
    }
    named_css_color(&lower)
}

fn parse_hex_color(hex: &str) -> Option<Rgba> {
    let b = hex.as_bytes();
    let hex_nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let hex_byte =
        |hi: u8, lo: u8| -> Option<u8> { Some((hex_nibble(hi)? << 4) | hex_nibble(lo)?) };
    match b.len() {
        3 => {
            let r = hex_nibble(b[0])? * 17;
            let g = hex_nibble(b[1])? * 17;
            let bl = hex_nibble(b[2])? * 17;
            Some(Rgba::rgb(r, g, bl))
        }
        4 => {
            let r = hex_nibble(b[0])? * 17;
            let g = hex_nibble(b[1])? * 17;
            let bl = hex_nibble(b[2])? * 17;
            let a = f64::from(hex_nibble(b[3])? * 17) / 255.0;
            Some(Rgba::from_rgba(r, g, bl, a))
        }
        6 => Some(Rgba::rgb(
            hex_byte(b[0], b[1])?,
            hex_byte(b[2], b[3])?,
            hex_byte(b[4], b[5])?,
        )),
        8 => {
            let r = hex_byte(b[0], b[1])?;
            let g = hex_byte(b[2], b[3])?;
            let bl = hex_byte(b[4], b[5])?;
            let a = f64::from(hex_byte(b[6], b[7])?) / 255.0;
            Some(Rgba::from_rgba(r, g, bl, a))
        }
        _ => None,
    }
}

fn split_color_args(inner: &str) -> (Vec<&str>, Option<&str>) {
    let (head, alpha_part) = if let Some((l, r)) = inner.split_once('/') {
        (l, Some(r.trim()))
    } else {
        (inner, None)
    };
    let parts: Vec<&str> = if head.contains(',') {
        head.split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .collect()
    } else {
        head.split_whitespace().collect()
    };
    (parts, alpha_part)
}

fn parse_alpha_token(tok: &str) -> Option<f64> {
    let t = tok.trim();
    if let Some(pct) = t.strip_suffix('%') {
        let v: f64 = pct.trim().parse().ok()?;
        Some((v / 100.0).clamp(0.0, 1.0))
    } else {
        let v: f64 = t.parse().ok()?;
        Some(v.clamp(0.0, 1.0))
    }
}

fn parse_rgb_fn(inner: &str) -> Option<Rgba> {
    let (parts, slash_alpha) = split_color_args(inner);
    if parts.len() < 3 {
        return None;
    }
    let parse_chan = |tok: &str| -> Option<u8> {
        let t = tok.trim();
        if let Some(pct) = t.strip_suffix('%') {
            let v: f64 = pct.trim().parse().ok()?;
            Some((v * 2.55).round().clamp(0.0, 255.0) as u8)
        } else {
            let v: f64 = t.parse().ok()?;
            Some(v.round().clamp(0.0, 255.0) as u8)
        }
    };
    let r = parse_chan(parts[0])?;
    let g = parse_chan(parts[1])?;
    let b = parse_chan(parts[2])?;
    let a = if let Some(sa) = slash_alpha {
        parse_alpha_token(sa)?
    } else if parts.len() >= 4 {
        parse_alpha_token(parts[3])?
    } else {
        1.0
    };
    Some(Rgba::from_rgba(r, g, b, a))
}

fn parse_hsl_fn(inner: &str) -> Option<Rgba> {
    let (parts, slash_alpha) = split_color_args(inner);
    if parts.len() < 3 {
        return None;
    }
    let h_raw = parts[0].trim();
    let h: f64 = h_raw
        .strip_suffix("deg")
        .unwrap_or(h_raw)
        .trim()
        .parse()
        .ok()?;
    let s: f64 = parts[1].trim().strip_suffix('%')?.trim().parse().ok()?;
    let l: f64 = parts[2].trim().strip_suffix('%')?.trim().parse().ok()?;
    let a = if let Some(sa) = slash_alpha {
        parse_alpha_token(sa)?
    } else if parts.len() >= 4 {
        parse_alpha_token(parts[3])?
    } else {
        1.0
    };
    Some(hsl_to_rgba(h, s / 100.0, l / 100.0, a))
}

fn named_css_color(name: &str) -> Option<Rgba> {
    match name {
        "transparent" => Some(Rgba::from_rgba(0, 0, 0, 0.0)),
        "black" => Some(Rgba::rgb(0, 0, 0)),
        "white" => Some(Rgba::rgb(255, 255, 255)),
        "gray" | "grey" => Some(Rgba::rgb(128, 128, 128)),
        "silver" => Some(Rgba::rgb(192, 192, 192)),
        "dimgray" | "dimgrey" => Some(Rgba::rgb(105, 105, 105)),
        "lightgray" | "lightgrey" => Some(Rgba::rgb(211, 211, 211)),
        "darkgray" | "darkgrey" => Some(Rgba::rgb(169, 169, 169)),
        "slategray" | "slategrey" => Some(Rgba::rgb(112, 128, 144)),
        "red" => Some(Rgba::rgb(255, 0, 0)),
        "darkred" => Some(Rgba::rgb(139, 0, 0)),
        "crimson" => Some(Rgba::rgb(220, 20, 60)),
        "orange" => Some(Rgba::rgb(255, 165, 0)),
        "amber" => Some(Rgba::rgb(245, 158, 11)),
        "yellow" => Some(Rgba::rgb(255, 255, 0)),
        "green" => Some(Rgba::rgb(0, 128, 0)),
        "lime" => Some(Rgba::rgb(0, 255, 0)),
        "emerald" => Some(Rgba::rgb(16, 185, 129)),
        "teal" => Some(Rgba::rgb(0, 128, 128)),
        "cyan" | "aqua" => Some(Rgba::rgb(0, 255, 255)),
        "blue" => Some(Rgba::rgb(0, 0, 255)),
        "navy" => Some(Rgba::rgb(0, 0, 128)),
        "royalblue" => Some(Rgba::rgb(65, 105, 225)),
        "indigo" => Some(Rgba::rgb(75, 0, 130)),
        "purple" => Some(Rgba::rgb(128, 0, 128)),
        "violet" => Some(Rgba::rgb(238, 130, 238)),
        "magenta" | "fuchsia" => Some(Rgba::rgb(255, 0, 255)),
        "pink" => Some(Rgba::rgb(255, 192, 203)),
        "beige" => Some(Rgba::rgb(245, 245, 220)),
        "ivory" => Some(Rgba::rgb(255, 255, 240)),
        "whitesmoke" => Some(Rgba::rgb(245, 245, 245)),
        _ => None,
    }
}

/// Named modular typographic scales used for scale ratio compliance scoring.
pub const MODULAR_SCALES: &[(&str, f64)] = &[
    ("minor-second", 1.067),
    ("major-second", 1.125),
    ("minor-third", 1.200),
    ("major-third", 1.250),
    ("perfect-fourth", 1.333),
    ("augmented-fourth", 1.414),
    ("perfect-fifth", 1.500),
    ("golden-ratio", 1.618),
];

/// Summary of modular typographic scale compliance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypeScaleMetrics {
    pub body_px: f64,
    pub max_heading_px: f64,
    pub headline_to_body_ratio: f64,
    pub nearest_scale_name: String,
    pub nearest_scale_ratio: f64,
    pub compliance_score: f64,
    pub is_flat: bool,
}

/// Evaluates modular typographic scale compliance given a body size and heading sizes (in `px`).
pub fn type_scale_compliance(body_px: f64, heading_pxs: &[f64]) -> TypeScaleMetrics {
    let body = if body_px > 0.0 { body_px } else { 16.0 };
    let max_heading = heading_pxs.iter().copied().fold(body, f64::max);
    let ratio = max_heading / body;

    let mut sizes: Vec<f64> = heading_pxs.iter().copied().filter(|v| *v > 0.0).collect();
    sizes.push(body);
    sizes.sort_by(f64::total_cmp);
    sizes.dedup_by(|a, b| (*a - *b).abs() < 0.25);

    let mut step_ratios = Vec::new();
    for win in sizes.windows(2) {
        if win[0] > 0.0 {
            step_ratios.push(win[1] / win[0]);
        }
    }
    let avg_step = if step_ratios.is_empty() {
        ratio
    } else {
        step_ratios.iter().sum::<f64>() / step_ratios.len() as f64
    };

    let mut best_name = "major-third";
    let mut best_ratio = 1.250;
    let mut best_err = f64::INFINITY;
    for &(name, r) in MODULAR_SCALES {
        let err = (avg_step - r).abs();
        if err < best_err {
            best_err = err;
            best_name = name;
            best_ratio = r;
        }
    }

    let is_flat = !heading_pxs.is_empty() && ratio < 1.25;
    let compliance_score = if heading_pxs.is_empty() {
        1.0
    } else if is_flat {
        (ratio / 1.25).clamp(0.0, 0.75)
    } else {
        (1.0 - (best_err / best_ratio).min(0.65)).clamp(0.0, 1.0)
    };

    TypeScaleMetrics {
        body_px: body,
        max_heading_px: max_heading,
        headline_to_body_ratio: ratio,
        nearest_scale_name: best_name.to_owned(),
        nearest_scale_ratio: best_ratio,
        compliance_score,
        is_flat,
    }
}

/// Summary of 4px/8px spatial rhythm adherence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpacingRhythmMetrics {
    pub total_tokens: usize,
    pub on_4px_grid: usize,
    pub on_8px_grid: usize,
    pub on_4px_ratio: f64,
    pub on_8px_ratio: f64,
    pub distinct_steps: usize,
    pub is_monotonous: bool,
    pub compliance_score: f64,
}

/// Evaluates adherence of spacing tokens (`padding`, `margin`, `gap` in `px`) to the 4px/8px grid.
pub fn spacing_rhythm_adherence(spacings_px: &[f64]) -> SpacingRhythmMetrics {
    let non_zero: Vec<f64> = spacings_px
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v > 2.5)
        .collect();
    if non_zero.is_empty() {
        return SpacingRhythmMetrics {
            total_tokens: 0,
            on_4px_grid: 0,
            on_8px_grid: 0,
            on_4px_ratio: 1.0,
            on_8px_ratio: 1.0,
            distinct_steps: 0,
            is_monotonous: false,
            compliance_score: 1.0,
        };
    }

    let is_mult = |val: f64, step: f64| -> bool {
        let rem = (val / step).fract();
        let dist = rem.min(1.0 - rem) * step;
        dist <= 0.55
    };

    let mut on_4 = 0usize;
    let mut on_8 = 0usize;
    let mut rounded_steps: Vec<i64> = Vec::with_capacity(non_zero.len());
    for &v in &non_zero {
        if is_mult(v, 4.0) {
            on_4 += 1;
        }
        if is_mult(v, 8.0) {
            on_8 += 1;
        }
        rounded_steps.push(v.round() as i64);
    }
    rounded_steps.sort_unstable();
    rounded_steps.dedup();

    let total = non_zero.len();
    let r4 = on_4 as f64 / total as f64;
    let r8 = on_8 as f64 / total as f64;
    let distinct = rounded_steps.len();
    let is_monotonous = total >= 4 && distinct <= 1;
    let rhythm_bonus = if distinct >= 2 { 1.0 } else { 0.75 };
    let score = (0.7 * r4 + 0.3 * r8) * rhythm_bonus;

    SpacingRhythmMetrics {
        total_tokens: total,
        on_4px_grid: on_4,
        on_8px_grid: on_8,
        on_4px_ratio: r4,
        on_8px_ratio: r8,
        distinct_steps: distinct,
        is_monotonous,
        compliance_score: score.clamp(0.0, 1.0),
    }
}

/// Touch-target compliance assessment (`>= 24x24px` WCAG 2.2 AA, `>= 44x44px` recommended).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TouchTargetAssessment {
    pub width_px: f64,
    pub height_px: f64,
    pub min_dim_px: f64,
    pub meets_wcag_aa_24: bool,
    pub meets_recommended_44: bool,
}

/// Evaluates touch-target geometry against WCAG 2.2 AA (`24x24px`) and recommended (`44x44px`) bars.
#[inline]
pub fn touch_target_compliance(width_px: f64, height_px: f64) -> TouchTargetAssessment {
    let w = width_px.max(0.0);
    let h = height_px.max(0.0);
    let min_dim = w.min(h);
    TouchTargetAssessment {
        width_px: w,
        height_px: h,
        min_dim_px: min_dim,
        meets_wcag_aa_24: w >= 24.0 && h >= 24.0,
        meets_recommended_44: w >= 44.0 && h >= 44.0,
    }
}

/// Input layout counters for visual density and symmetry balance math.
#[derive(Debug, Clone, Copy, Default)]
pub struct LayoutGeometryStats {
    pub total_elements: usize,
    pub text_chars: usize,
    pub interactive_elements: usize,
    pub card_groups: usize,
    pub homogeneous_card_groups: usize,
    pub badge_count: usize,
}

/// Visual density and structural symmetry balance summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayoutBalanceMetrics {
    pub text_per_element: f64,
    pub interactive_ratio: f64,
    pub badge_density: f64,
    pub symmetry_balance_score: f64,
}

/// Computes visual density and symmetry balance metrics (`0.0..=1.0`).
pub fn layout_density_and_symmetry(stats: LayoutGeometryStats) -> LayoutBalanceMetrics {
    let elems = stats.total_elements.max(1) as f64;
    let text_per_element = stats.text_chars as f64 / elems;
    let interactive_ratio = stats.interactive_elements as f64 / elems;
    let badge_density = stats.badge_count as f64 / elems;

    let mut balance = 1.0;
    if stats.homogeneous_card_groups > 0 {
        balance -= (0.20 * stats.homogeneous_card_groups as f64).min(0.45);
    }
    if stats.badge_count >= 6 {
        balance -= (0.04 * (stats.badge_count - 5) as f64).min(0.30);
    }
    if interactive_ratio > 0.55 && stats.total_elements >= 12 {
        balance -= 0.15;
    }

    LayoutBalanceMetrics {
        text_per_element,
        interactive_ratio,
        badge_density,
        symmetry_balance_score: balance.clamp(0.0, 1.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wcag_and_apca_math_matches_reference_pairs() {
        let black = Rgba::rgb(0, 0, 0);
        let white = Rgba::rgb(255, 255, 255);
        let ratio = wcag_contrast_ratio(black, white);
        assert!((ratio - 21.0).abs() < 0.01, "expected 21:1, got {ratio}");

        let lc_bow = apca_contrast_lc(black, white);
        assert!(lc_bow > 100.0, "expected BoW Lc > 100, got {lc_bow}");
        let lc_wob = apca_contrast_lc(white, black);
        assert!(lc_wob < -100.0, "expected WoB Lc < -100, got {lc_wob}");

        // #9ca3af on #ffffff is ~2.54:1 (fails AA)
        let muted = parse_css_color("#9ca3af").unwrap();
        let muted_ratio = wcag_contrast_ratio(muted, white);
        assert!(muted_ratio > 2.4 && muted_ratio < 2.7);
        assert!(apca_contrast_lc(muted, white).abs() < 55.0);
    }

    #[test]
    fn parses_hex_rgb_hsl_and_named_colors() {
        assert_eq!(parse_css_color("#fff"), Some(Rgba::rgb(255, 255, 255)));
        assert_eq!(parse_css_color("#6366f1"), Some(Rgba::rgb(99, 102, 241)));
        assert_eq!(
            parse_css_color("rgb(17, 24, 39)"),
            Some(Rgba::rgb(17, 24, 39))
        );
        let hsl = parse_css_color("hsl(239, 84%, 67%)").unwrap();
        assert!(is_ai_purple_indigo(hsl));
    }

    #[test]
    fn type_scale_and_spacing_and_touch_metrics_work() {
        let flat = type_scale_compliance(16.0, &[18.0, 16.0]);
        assert!(flat.is_flat);
        let good = type_scale_compliance(16.0, &[36.0, 24.0, 20.0]);
        assert!(!good.is_flat);
        assert!(good.compliance_score > 0.7);

        let rhythm = spacing_rhythm_adherence(&[8.0, 16.0, 24.0, 32.0]);
        assert!((rhythm.on_4px_ratio - 1.0).abs() < 1e-6);
        assert!(!rhythm.is_monotonous);

        let mono = spacing_rhythm_adherence(&[16.0, 16.0, 16.0, 16.0]);
        assert!(mono.is_monotonous);

        let small = touch_target_compliance(20.0, 20.0);
        assert!(!small.meets_wcag_aa_24);
        assert!(!small.meets_recommended_44);
        let ok = touch_target_compliance(44.0, 48.0);
        assert!(ok.meets_wcag_aa_24);
        assert!(ok.meets_recommended_44);
    }
}
