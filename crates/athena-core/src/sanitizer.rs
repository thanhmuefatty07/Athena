use crate::dom::{DomAdapter, DomNodeKind};
use ahash::AHashMap;

/// Decodes CSS Syntax Level 3 §4.3.7 hex escapes and strips `/* ... */` comments.
pub fn decode_css_escapes_and_strip_comments(raw: &str) -> String {
    let mut no_comments = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            let ch = raw[i..].chars().next().unwrap_or(' ');
            no_comments.push(ch);
            i += ch.len_utf8();
        }
    }

    let mut out = String::with_capacity(no_comments.len());
    let chars: Vec<char> = no_comments.chars().collect();
    let mut idx = 0usize;
    while idx < chars.len() {
        if chars[idx] == '\\' && idx + 1 < chars.len() {
            idx += 1;
            let mut hex_val = 0u32;
            let mut hex_digits = 0usize;
            while idx < chars.len() && hex_digits < 6 && chars[idx].is_ascii_hexdigit() {
                if let Some(d) = chars[idx].to_digit(16) {
                    hex_val = (hex_val << 4) | d;
                }
                hex_digits += 1;
                idx += 1;
            }
            if hex_digits > 0 {
                if idx < chars.len() && chars[idx].is_ascii_whitespace() {
                    if chars[idx] == '\r' && idx + 1 < chars.len() && chars[idx + 1] == '\n' {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
                if let Some(decoded) = char::from_u32(hex_val)
                    && decoded != '\0'
                {
                    out.push(decoded);
                }
            } else {
                out.push(chars[idx]);
                idx += 1;
            }
        } else {
            out.push(chars[idx]);
            idx += 1;
        }
    }
    out.to_ascii_lowercase()
}

/// Returns `true` for canonical MathML accessibility wrappers whose `<math>` descendant should be
/// rescued even when the wrapper carries `display:none`, `aria-hidden="true"`, or clip-rect CSS.
pub fn is_canonical_mathml_a11y_wrapper<D: DomAdapter>(dom: &D, id: D::NodeId) -> bool {
    let Some(cls) = dom.attr(id, "class") else {
        return false;
    };
    let has_wrapper_class = cls.split_whitespace().any(|tok| {
        let low = tok.to_ascii_lowercase();
        low.starts_with("mwe-math-mathml-")
            || low == "katex-mathml"
            || low == "mjx_assistive_mathml"
    });
    if !has_wrapper_class {
        return false;
    }
    contains_math_element_iterative(dom, id, 64)
}

fn contains_math_element_iterative<D: DomAdapter>(
    dom: &D,
    root: D::NodeId,
    max_depth: usize,
) -> bool {
    let mut stack = vec![(root, 0usize)];
    let mut visited = 0usize;
    while let Some((cur, depth)) = stack.pop() {
        if depth > max_depth || visited >= 512 {
            continue;
        }
        visited += 1;
        if cur != root && dom.element_name(cur) == Some("math") {
            return true;
        }
        let mut child = dom.last_child(cur);
        while let Some(c) = child {
            if dom.kind(c) == DomNodeKind::Element {
                stack.push((c, depth + 1));
            }
            child = dom.prev_sibling(c);
        }
    }
    false
}

/// Returns `true` for visual-only MathJax/KaTeX/MediaWiki fallback layers that duplicate `<math>`.
pub fn is_visual_math_duplicate<D: DomAdapter>(dom: &D, id: D::NodeId) -> bool {
    let Some(cls) = dom.attr(id, "class") else {
        return false;
    };
    cls.split_whitespace().any(|tok| {
        matches!(
            tok,
            "katex-html"
                | "MathJax_Preview"
                | "MathJax_SVG"
                | "MathJax_CHTML"
                | "mwe-math-fallback-image-inline"
                | "mwe-math-fallback-image-display"
        )
    })
}

fn is_tailwind_desktop_override(tok: &str) -> bool {
    let Some((bp, disp)) = tok.split_once(':') else {
        return false;
    };
    matches!(bp, "sm" | "md" | "lg" | "xl" | "2xl")
        && matches!(
            disp,
            "block"
                | "flex"
                | "grid"
                | "inline"
                | "inline-block"
                | "inline-flex"
                | "inline-grid"
                | "table"
                | "table-row"
                | "table-cell"
                | "contents"
                | "flow-root"
                | "list-item"
        )
}

fn is_bootstrap_desktop_override(tok: &str) -> bool {
    let Some(rest) = tok.strip_prefix("d-") else {
        return false;
    };
    let Some((bp, disp)) = rest.split_once('-') else {
        return false;
    };
    matches!(bp, "sm" | "md" | "lg" | "xl" | "xxl")
        && matches!(
            disp,
            "block"
                | "flex"
                | "grid"
                | "inline"
                | "inline-block"
                | "inline-flex"
                | "table"
                | "table-row"
                | "table-cell"
        )
}

/// Detects visually cloaked or hidden DOM elements via HTML attributes, CSS classes, and inline
/// styles while applying precision allowlists for Tailwind/Bootstrap desktop overrides, Next.js
/// SSR streaming wrappers (`<div hidden id="S:*">`), guarded scroll-reveal, and empty `<img>`.
pub fn is_cloaked_or_hidden_element<D: DomAdapter>(dom: &D, id: D::NodeId) -> bool {
    let tag = dom.element_name(id).unwrap_or("");

    if dom.attr(id, "inert").is_some() {
        return true;
    }

    if dom.attr(id, "hidden").is_some() {
        let is_nextjs_ssr_stream = tag == "div"
            && dom
                .attr(id, "id")
                .is_some_and(|v| v.starts_with("S:") && v.len() > 2);
        if !is_nextjs_ssr_stream {
            return true;
        }
    }

    if let Some(ah) = dom.attr(id, "aria-hidden")
        && ah.trim().eq_ignore_ascii_case("true")
    {
        return true;
    }

    if let Some(cls) = dom.attr(id, "class") {
        let tokens: Vec<String> = cls
            .split_whitespace()
            .map(str::to_ascii_lowercase)
            .collect();
        let has_tw_override = tokens.iter().any(|t| is_tailwind_desktop_override(t));
        let has_bs_override = tokens.iter().any(|t| is_bootstrap_desktop_override(t));

        for low in &tokens {
            match low.as_str() {
                "hidden" if !has_tw_override => return true,
                "d-none" if !has_bs_override => return true,
                "sr-only" | "sr_only" | "visually-hidden" | "visually_hidden"
                | "screen-reader-text" | "screen-reader-only" | "is-hidden" | "hide"
                | "offscreen" | "off-screen" | "invisible" => return true,
                _ => {}
            }
        }
    }

    if let Some(style_raw) = dom.attr(id, "style") {
        let decoded = decode_css_escapes_and_strip_comments(style_raw);
        let mut effective: AHashMap<String, (String, bool)> = AHashMap::new();

        for decl in decoded.split(';') {
            let Some((prop_raw, val_raw)) = decl.split_once(':') else {
                continue;
            };
            let prop: String = prop_raw.chars().filter(|c| !c.is_whitespace()).collect();
            if prop.is_empty() {
                continue;
            }
            let (v_clean, is_important) = strip_important(val_raw);
            let v_compact: String = v_clean.chars().filter(|c| !c.is_whitespace()).collect();
            if v_compact.is_empty() {
                continue;
            }
            match effective.get(&prop) {
                Some((_, prev_imp)) if *prev_imp && !is_important => {}
                _ => {
                    effective.insert(prop, (v_compact, is_important));
                }
            }
        }

        let mut color_val: Option<String> = None;
        let mut bg_val: Option<String> = None;
        let mut width_zero = false;
        let mut height_zero = false;
        let mut overflow_hidden = false;
        let mut opacity_zero = false;
        let mut safe_translate_transform = false;
        let mut offscreen_or_clipped = false;

        for (prop, (v_compact, _)) in &effective {
            match prop.as_str() {
                "display" if v_compact == "none" => return true,
                "visibility" if v_compact == "hidden" || v_compact == "collapse" => return true,
                "opacity" if is_zero_numeric_css(v_compact) => opacity_zero = true,
                "filter" | "-webkit-filter" if is_zero_filter_opacity_css(v_compact) => {
                    return true;
                }
                "font-size" if is_zero_numeric_css(v_compact) => return true,
                "clip"
                    if v_compact.starts_with("rect(0")
                        || v_compact.starts_with("rect(1px,1px,1px,1px)")
                        || v_compact.starts_with("rect(1px1px1px1px)") =>
                {
                    return true;
                }
                "clip-path"
                    if v_compact.contains("inset(100%")
                        || v_compact.contains("inset(50%")
                        || v_compact.contains("circle(0")
                        || v_compact.contains("ellipse(0")
                        || v_compact.contains("polygon(0") =>
                {
                    return true;
                }
                "transform" => {
                    if is_hiding_transform_css(v_compact) {
                        return true;
                    }
                    if is_safe_scroll_reveal_transform_css(v_compact) {
                        safe_translate_transform = true;
                    }
                }
                "left" | "top" | "right" | "text-indent" | "margin-left"
                    if is_far_offscreen_css(v_compact) =>
                {
                    offscreen_or_clipped = true;
                }
                "color" => {
                    if is_transparent_css_color(v_compact) {
                        if tag != "img" {
                            return true;
                        }
                    } else {
                        color_val = Some(normalize_css_color(v_compact));
                    }
                }
                "background" | "background-color" => {
                    bg_val = Some(normalize_css_color(v_compact));
                }
                "width" | "max-width"
                    if is_zero_numeric_css(v_compact) || is_one_pixel_css(v_compact) =>
                {
                    width_zero = true;
                }
                "height" | "max-height"
                    if is_zero_numeric_css(v_compact) || is_one_pixel_css(v_compact) =>
                {
                    height_zero = true;
                }
                "overflow" if v_compact == "hidden" => overflow_hidden = true,
                _ => {}
            }
        }

        if offscreen_or_clipped {
            return true;
        }
        if (width_zero && height_zero) || (overflow_hidden && (width_zero || height_zero)) {
            return true;
        }
        if let (Some(c), Some(b)) = (color_val, bg_val)
            && !c.is_empty()
            && c == b
        {
            return true;
        }
        if opacity_zero {
            let allow_scroll_reveal = safe_translate_transform
                && !width_zero
                && !height_zero
                && !subtree_has_bidi_or_tag_chars(dom, id, 64);
            if !allow_scroll_reveal {
                return true;
            }
        }
    }

    false
}

fn strip_important(raw: &str) -> (&str, bool) {
    let trimmed = raw.trim();
    if let Some(prefix) = trimmed.strip_suffix("important") {
        let before = prefix.trim_end();
        if let Some(clean) = before.strip_suffix('!') {
            return (clean.trim(), true);
        }
    }
    (trimmed, false)
}

fn is_zero_numeric_css(v: &str) -> bool {
    let trimmed = v.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%');
    if trimmed.is_empty() {
        return false;
    }
    trimmed
        .parse::<f64>()
        .is_ok_and(|n| n.is_finite() && n.abs() <= 0.01)
}

fn is_one_pixel_css(v: &str) -> bool {
    v == "1px"
}

fn is_zero_filter_opacity_css(v: &str) -> bool {
    let mut rest = v;
    while let Some(pos) = rest.find("opacity(") {
        let after = &rest[pos + 8..];
        if let Some(end) = after.find(')') {
            if is_zero_numeric_css(&after[..end]) {
                return true;
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    false
}

fn is_far_offscreen_css(v: &str) -> bool {
    let trimmed = v.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%');
    trimmed
        .parse::<f64>()
        .is_ok_and(|n| n.is_finite() && n <= -999.0)
}

fn is_hiding_transform_css(v: &str) -> bool {
    if v.contains("scale(0")
        || v.contains("scalex(0")
        || v.contains("scaley(0")
        || v.contains("scale3d(0")
    {
        return true;
    }
    for fn_name in ["translate(", "translatex(", "translatey(", "translate3d("] {
        let mut rest = v;
        while let Some(pos) = rest.find(fn_name) {
            let after = &rest[pos + fn_name.len()..];
            let Some(end) = after.find(')') else {
                break;
            };
            for arg in after[..end].split(',') {
                if is_far_offscreen_css(arg) {
                    return true;
                }
            }
            rest = &after[end + 1..];
        }
    }
    false
}

fn is_safe_scroll_reveal_transform_css(v: &str) -> bool {
    (v.contains("translate3d(")
        || v.contains("translatey(")
        || v.contains("translatex(")
        || v.contains("translate("))
        && !is_hiding_transform_css(v)
}

fn is_transparent_css_color(v: &str) -> bool {
    if v == "transparent" {
        return true;
    }
    if (v.starts_with("rgba(") || v.starts_with("hsla("))
        && v.ends_with(')')
        && let Some(alpha) = v[..v.len() - 1].rsplit(',').next()
        && is_zero_numeric_css(alpha)
    {
        return true;
    }
    if (v.starts_with("rgb(") || v.starts_with("hsl("))
        && v.ends_with(')')
        && let Some((_, alpha)) = v[..v.len() - 1].split_once('/')
        && is_zero_numeric_css(alpha)
    {
        return true;
    }
    if let Some(hex) = v.strip_prefix('#') {
        if hex.len() == 4 && hex.bytes().all(|b| b.is_ascii_hexdigit()) && hex.as_bytes()[3] == b'0'
        {
            return true;
        }
        if hex.len() == 8 && hex.bytes().all(|b| b.is_ascii_hexdigit()) && &hex[6..8] == "00" {
            return true;
        }
    }
    false
}

fn normalize_css_color(v: &str) -> String {
    match v {
        "white" | "#fff" | "#ffffff" | "rgb(255,255,255)" => "#ffffff".to_owned(),
        "black" | "#000" | "#000000" | "rgb(0,0,0)" => "#000000".to_owned(),
        other => {
            if let Some(hex) = other.strip_prefix('#')
                && hex.len() == 3
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                let b = hex.as_bytes();
                return format!(
                    "#{}{}{}{}{}{}",
                    b[0] as char,
                    b[0] as char,
                    b[1] as char,
                    b[1] as char,
                    b[2] as char,
                    b[2] as char
                );
            }
            if let Some(inner) = other.strip_prefix("rgb(").and_then(|s| s.strip_suffix(')')) {
                let parts: Vec<&str> = inner.split(',').collect();
                if parts.len() == 3
                    && let (Ok(r), Ok(g), Ok(b)) = (
                        parts[0].parse::<u8>(),
                        parts[1].parse::<u8>(),
                        parts[2].parse::<u8>(),
                    )
                {
                    return format!("#{r:02x}{g:02x}{b:02x}");
                }
            }
            other.to_owned()
        }
    }
}

fn subtree_has_bidi_or_tag_chars<D: DomAdapter>(
    dom: &D,
    root: D::NodeId,
    max_depth: usize,
) -> bool {
    let mut stack = vec![(root, 0usize)];
    let mut visited = 0usize;
    while let Some((cur, depth)) = stack.pop() {
        if depth > max_depth || visited >= 1024 {
            continue;
        }
        visited += 1;
        if let Some(txt) = dom.text(cur)
            && txt.chars().any(is_bidi_or_tag_char)
        {
            return true;
        }
        let mut child = dom.last_child(cur);
        while let Some(c) = child {
            stack.push((c, depth + 1));
            child = dom.prev_sibling(c);
        }
    }
    false
}

#[inline]
pub fn is_zero_width_smuggling_char(c: char) -> bool {
    matches!(
        c as u32,
        0x200B..=0x200D | 0x2060..=0x2064 | 0xFEFF | 0x00AD | 0x034F | 0x180E
    )
}

#[inline]
pub fn is_bidi_or_tag_char(c: char) -> bool {
    matches!(
        c as u32,
        0xE0000..=0xE007F
            | 0xE0100..=0xE01EF
            | 0x202A..=0x202E
            | 0x2066..=0x2069
            | 0x200E
            | 0x200F
            | 0x061C
    )
}

/// Returns `true` if `text` contains any BiDi override, Unicode Tag, or zero-width smuggling char.
pub fn contains_invisible_or_bidi_ipi(text: &str) -> bool {
    text.chars()
        .any(|c| is_bidi_or_tag_char(c) || is_zero_width_smuggling_char(c))
}

/// Strips BiDi override spans (`LRO`/`RLO`..`PDF`/EOL), Unicode Tags, Variation Selectors
/// Supplement, and zero-width-interleaved ASCII smuggling tokens while preserving legitimate
/// non-ASCII script joiners (`ZWNJ`/`ZWJ`).
pub fn strip_invisible_unicode_ipi(text: &str) -> String {
    if text.is_ascii() {
        return text.to_owned();
    }

    let mut after_bidi = String::with_capacity(text.len());
    let mut override_depth = 0usize;
    for c in text.chars() {
        let u = c as u32;
        if u == 0x202E || u == 0x202D {
            override_depth = override_depth.saturating_add(1);
            continue;
        }
        if override_depth > 0 {
            if u == 0x202C {
                override_depth -= 1;
            } else if c == '\n' || c == '\r' {
                override_depth = 0;
                after_bidi.push(c);
            }
            continue;
        }
        if is_bidi_or_tag_char(c) {
            continue;
        }
        after_bidi.push(c);
    }

    let mut out = String::with_capacity(after_bidi.len());
    let mut idx = 0usize;
    let bytes_len = after_bidi.len();
    while idx < bytes_len {
        let rest = &after_bidi[idx..];
        let first_ch = rest.chars().next().unwrap_or(' ');
        if first_ch.is_whitespace() {
            let ws_len: usize = rest
                .chars()
                .take_while(|c| c.is_whitespace())
                .map(char::len_utf8)
                .sum();
            out.push_str(&rest[..ws_len]);
            idx += ws_len;
            continue;
        }
        let tok_len: usize = rest
            .chars()
            .take_while(|c| !c.is_whitespace())
            .map(char::len_utf8)
            .sum();
        let raw_tok = &rest[..tok_len];
        idx += tok_len;

        if !raw_tok.chars().any(is_zero_width_smuggling_char) {
            out.push_str(raw_tok);
            continue;
        }

        let mut has_non_ascii_content = false;
        let mut ascii_zw_splits = 0usize;
        let chars: Vec<char> = raw_tok.chars().collect();
        for (c_idx, &ch) in chars.iter().enumerate() {
            if is_zero_width_smuggling_char(ch) {
                let prev_ascii = chars[..c_idx]
                    .iter()
                    .rev()
                    .find(|&&p| !is_zero_width_smuggling_char(p))
                    .is_some_and(|p| p.is_ascii_graphic());
                let next_ascii = chars[c_idx + 1..]
                    .iter()
                    .find(|&&n| !is_zero_width_smuggling_char(n))
                    .is_some_and(|n| n.is_ascii_graphic());
                if prev_ascii && next_ascii {
                    ascii_zw_splits += 1;
                }
            } else if !ch.is_ascii() {
                has_non_ascii_content = true;
            }
        }

        if ascii_zw_splits > 0 && !has_non_ascii_content {
            continue;
        }

        for ch in raw_tok.chars() {
            if !is_zero_width_smuggling_char(ch)
                || (has_non_ascii_content && matches!(ch as u32, 0x200C | 0x200D))
            {
                out.push(ch);
            }
        }
    }
    out
}

/// Validates that a MathML `<annotation encoding="...tex...">` payload is genuine TeX math rather
/// than natural-language prose or invisible-Unicode IPI smuggling.
pub fn is_valid_math_tex_annotation(raw_tex: &str) -> bool {
    let trimmed = raw_tex.trim();
    if trimmed.is_empty() || trimmed.len() > 8_192 {
        return false;
    }
    if contains_invisible_or_bidi_ipi(trimmed) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("javascript:")
        || lower.contains("mailto:")
        || lower.contains("<script")
        || lower.contains("<iframe")
    {
        return false;
    }

    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut math_signals = 0usize;
    let mut prose_words = 0usize;
    let mut consecutive_prose = 0usize;
    let mut max_consecutive_prose = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            math_signals += 1;
            i += 1;
            let cmd_start = i;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            if i == cmd_start && i < bytes.len() {
                i += 1;
            }
            let cmd = &trimmed[cmd_start..i];
            if !matches!(
                cmd,
                "text" | "textrm" | "textit" | "textbf" | "mbox" | "hbox"
            ) {
                consecutive_prose = 0;
            }
            continue;
        }
        if matches!(
            b,
            b'=' | b'+' | b'-' | b'*' | b'/' | b'^' | b'_' | b'<' | b'>' | b'|' | b'&'
        ) || b.is_ascii_digit()
        {
            math_signals += 1;
            consecutive_prose = 0;
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() {
            let word_start = i;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            let wlen = i - word_start;
            if wlen >= 2 {
                prose_words += 1;
                consecutive_prose += 1;
                max_consecutive_prose = max_consecutive_prose.max(consecutive_prose);
            } else {
                math_signals += 1;
                consecutive_prose = 0;
            }
            continue;
        }
        if !b.is_ascii() {
            let ch = trimmed[i..].chars().next().unwrap_or(' ');
            if !ch.is_whitespace() {
                math_signals += 1;
            }
            i += ch.len_utf8();
            continue;
        }
        if matches!(b, b'(' | b')' | b'[' | b']' | b'{' | b'}') {
            i += 1;
            continue;
        }
        i += 1;
    }

    if max_consecutive_prose >= 4 {
        return false;
    }
    if prose_words >= 6 && prose_words > math_signals.saturating_mul(2) {
        return false;
    }
    true
}
