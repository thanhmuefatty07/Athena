#![forbid(unsafe_code)]
//! Canonical TOON (Token-Oriented Object Notation) encoder and decoder for structured and
//! tabular Athena extraction outputs.

use crate::error::{CoreError, CoreResult};
use crate::parser::ParsedDocument;
use crate::projection::ProjectedDocument;
use crate::types::DocumentOutput;
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Number as JsonNumber, Value as JsonValue};
use std::fmt::Write as _;

const INDENT_STR: &str = "  ";
const DEFAULT_MAX_TOON_BYTES: usize = 16 * 1024 * 1024;

/// Canonical TOON value model preserving object field order and integer/float distinction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<ToonValue>),
    Object(Vec<(String, ToonValue)>),
}

impl ToonValue {
    pub const MAX_TOON_DEPTH: usize = 64;
    pub const MAX_TOON_NODES: usize = 250_000;

    /// Converts a [`serde_json::Value`] into a [`ToonValue`].
    /// Lossy past [`Self::MAX_TOON_DEPTH`] (replaces deeper subtrees with `Null`);
    /// prefer [`Self::try_from_json`] for strict error reporting and global node caps.
    pub fn from_json(value: &JsonValue) -> Self {
        Self::from_json_depth(value, 0)
    }

    /// Strictly converts a [`serde_json::Value`] into a [`ToonValue`], failing with
    /// [`CoreError::BudgetExceeded`] if nesting exceeds [`Self::MAX_TOON_DEPTH`] or
    /// document-wide node count exceeds [`Self::MAX_TOON_NODES`].
    pub fn try_from_json(value: &JsonValue) -> CoreResult<Self> {
        let mut nodes = 0usize;
        Self::try_from_json_inner(value, 0, &mut nodes)
    }

    fn try_from_json_inner(value: &JsonValue, depth: usize, nodes: &mut usize) -> CoreResult<Self> {
        if depth > Self::MAX_TOON_DEPTH {
            return Err(CoreError::BudgetExceeded {
                resource: "toon_depth",
                observed: depth,
                limit: Self::MAX_TOON_DEPTH,
            });
        }
        *nodes = nodes.saturating_add(1);
        if *nodes > Self::MAX_TOON_NODES {
            return Err(CoreError::BudgetExceeded {
                resource: "toon_nodes",
                observed: *nodes,
                limit: Self::MAX_TOON_NODES,
            });
        }
        match value {
            JsonValue::Null => Ok(Self::Null),
            JsonValue::Bool(b) => Ok(Self::Bool(*b)),
            JsonValue::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(Self::Int(i))
                } else if let Some(u) = n.as_u64() {
                    if let Ok(i) = i64::try_from(u) {
                        Ok(Self::Int(i))
                    } else {
                        Ok(Self::Float(u as f64))
                    }
                } else if let Some(f) = n.as_f64() {
                    Ok(Self::Float(f))
                } else {
                    Ok(Self::Null)
                }
            }
            JsonValue::String(s) => Ok(Self::String(s.clone())),
            JsonValue::Array(arr) => {
                if arr.len() > Self::MAX_TOON_NODES.saturating_sub(*nodes) {
                    return Err(CoreError::BudgetExceeded {
                        resource: "toon_nodes",
                        observed: nodes.saturating_add(arr.len()),
                        limit: Self::MAX_TOON_NODES,
                    });
                }
                let mut out = Vec::with_capacity(arr.len().min(4096));
                for v in arr {
                    out.push(Self::try_from_json_inner(v, depth + 1, nodes)?);
                }
                Ok(Self::Array(out))
            }
            JsonValue::Object(map) => {
                if map.len() > Self::MAX_TOON_NODES.saturating_sub(*nodes) {
                    return Err(CoreError::BudgetExceeded {
                        resource: "toon_nodes",
                        observed: nodes.saturating_add(map.len()),
                        limit: Self::MAX_TOON_NODES,
                    });
                }
                let mut out = Vec::with_capacity(map.len().min(4096));
                for (k, v) in map {
                    out.push((k.clone(), Self::try_from_json_inner(v, depth + 1, nodes)?));
                }
                Ok(Self::Object(out))
            }
        }
    }

    fn from_json_depth(value: &JsonValue, depth: usize) -> Self {
        if depth > Self::MAX_TOON_DEPTH {
            return Self::Null;
        }
        match value {
            JsonValue::Null => Self::Null,
            JsonValue::Bool(b) => Self::Bool(*b),
            JsonValue::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Self::Int(i)
                } else if let Some(u) = n.as_u64() {
                    if let Ok(i) = i64::try_from(u) {
                        Self::Int(i)
                    } else {
                        Self::Float(u as f64)
                    }
                } else if let Some(f) = n.as_f64() {
                    Self::Float(f)
                } else {
                    Self::Null
                }
            }
            JsonValue::String(s) => Self::String(s.clone()),
            JsonValue::Array(arr) => Self::Array(
                arr.iter()
                    .map(|v| Self::from_json_depth(v, depth + 1))
                    .collect(),
            ),
            JsonValue::Object(map) => Self::Object(
                map.iter()
                    .map(|(k, v)| (k.clone(), Self::from_json_depth(v, depth + 1)))
                    .collect(),
            ),
        }
    }

    /// Converts a [`ToonValue`] back into a [`serde_json::Value`].
    /// Lossy past [`Self::MAX_TOON_DEPTH`] (replaces deeper subtrees with `Null`);
    /// prefer [`Self::try_to_json`] for strict error reporting and global node caps.
    pub fn to_json(&self) -> JsonValue {
        self.to_json_depth(0)
    }

    /// Strictly converts a [`ToonValue`] back into a [`serde_json::Value`], failing with
    /// [`CoreError::BudgetExceeded`] if nesting exceeds [`Self::MAX_TOON_DEPTH`] or
    /// document-wide node count exceeds [`Self::MAX_TOON_NODES`].
    pub fn try_to_json(&self) -> CoreResult<JsonValue> {
        let mut nodes = 0usize;
        self.try_to_json_inner(0, &mut nodes)
    }

    fn try_to_json_inner(&self, depth: usize, nodes: &mut usize) -> CoreResult<JsonValue> {
        if depth > Self::MAX_TOON_DEPTH {
            return Err(CoreError::BudgetExceeded {
                resource: "toon_depth",
                observed: depth,
                limit: Self::MAX_TOON_DEPTH,
            });
        }
        *nodes = nodes.saturating_add(1);
        if *nodes > Self::MAX_TOON_NODES {
            return Err(CoreError::BudgetExceeded {
                resource: "toon_nodes",
                observed: *nodes,
                limit: Self::MAX_TOON_NODES,
            });
        }
        match self {
            Self::Null => Ok(JsonValue::Null),
            Self::Bool(b) => Ok(JsonValue::Bool(*b)),
            Self::Int(i) => Ok(JsonValue::Number(JsonNumber::from(*i))),
            Self::Float(f) => Ok(JsonNumber::from_f64(*f)
                .map(JsonValue::Number)
                .unwrap_or(JsonValue::Null)),
            Self::String(s) => Ok(JsonValue::String(s.clone())),
            Self::Array(arr) => {
                if arr.len() > Self::MAX_TOON_NODES.saturating_sub(*nodes) {
                    return Err(CoreError::BudgetExceeded {
                        resource: "toon_nodes",
                        observed: nodes.saturating_add(arr.len()),
                        limit: Self::MAX_TOON_NODES,
                    });
                }
                let mut out = Vec::with_capacity(arr.len().min(4096));
                for v in arr {
                    out.push(v.try_to_json_inner(depth + 1, nodes)?);
                }
                Ok(JsonValue::Array(out))
            }
            Self::Object(entries) => {
                if entries.len() > Self::MAX_TOON_NODES.saturating_sub(*nodes) {
                    return Err(CoreError::BudgetExceeded {
                        resource: "toon_nodes",
                        observed: nodes.saturating_add(entries.len()),
                        limit: Self::MAX_TOON_NODES,
                    });
                }
                let mut map = JsonMap::with_capacity(entries.len().min(4096));
                for (k, v) in entries {
                    map.insert(k.clone(), v.try_to_json_inner(depth + 1, nodes)?);
                }
                Ok(JsonValue::Object(map))
            }
        }
    }

    fn to_json_depth(&self, depth: usize) -> JsonValue {
        if depth > Self::MAX_TOON_DEPTH {
            return JsonValue::Null;
        }
        match self {
            Self::Null => JsonValue::Null,
            Self::Bool(b) => JsonValue::Bool(*b),
            Self::Int(i) => JsonValue::Number(JsonNumber::from(*i)),
            Self::Float(f) => JsonNumber::from_f64(*f)
                .map(JsonValue::Number)
                .unwrap_or(JsonValue::Null),
            Self::String(s) => JsonValue::String(s.clone()),
            Self::Array(arr) => {
                JsonValue::Array(arr.iter().map(|v| v.to_json_depth(depth + 1)).collect())
            }
            Self::Object(entries) => {
                let mut map = JsonMap::with_capacity(entries.len());
                for (k, v) in entries {
                    map.insert(k.clone(), v.to_json_depth(depth + 1));
                }
                JsonValue::Object(map)
            }
        }
    }

    /// Converts any `serde::Serialize` value into a [`ToonValue`].
    pub fn from_serialize<T: Serialize>(value: &T) -> CoreResult<Self> {
        let json = serde_json::to_value(value)
            .map_err(|e| CoreError::SerializationError(e.to_string()))?;
        Self::try_from_json(&json)
    }

    #[inline]
    const fn is_scalar(&self) -> bool {
        !matches!(self, Self::Array(_) | Self::Object(_))
    }
}

/// Trait implemented by Athena extraction outputs supporting `--format toon`.
pub trait ToToon {
    /// Serializes this value into canonical TOON string format.
    fn to_toon_string(&self) -> String;
}

impl ToToon for DocumentOutput {
    fn to_toon_string(&self) -> String {
        document_output_to_toon(self)
    }
}

impl ToToon for ParsedDocument {
    fn to_toon_string(&self) -> String {
        parsed_document_to_toon(self)
    }
}

/// Encodes a [`ToonValue`] into canonical TOON format.
pub fn encode_toon(value: &ToonValue) -> String {
    encode_toon_with_limit(value, DEFAULT_MAX_TOON_BYTES).unwrap_or_default()
}

/// Encodes a [`ToonValue`] into canonical TOON format, failing fast if `max_bytes` is exceeded.
pub fn encode_toon_with_limit(value: &ToonValue, max_bytes: usize) -> CoreResult<String> {
    let mut out = String::new();
    encode_root(value, &mut out, max_bytes)?;
    Ok(out)
}

fn push_bounded(out: &mut String, piece: &str, max_bytes: usize) -> CoreResult<()> {
    let next = out.len().saturating_add(piece.len());
    if next > max_bytes {
        return Err(CoreError::BudgetExceeded {
            resource: "output_bytes",
            limit: max_bytes,
            observed: next,
        });
    }
    out.push_str(piece);
    Ok(())
}

fn push_indent(out: &mut String, level: usize, max_bytes: usize) -> CoreResult<()> {
    for _ in 0..level {
        push_bounded(out, INDENT_STR, max_bytes)?;
    }
    Ok(())
}

fn push_newline(out: &mut String, max_bytes: usize) -> CoreResult<()> {
    if !out.is_empty() {
        push_bounded(out, "\n", max_bytes)?;
    }
    Ok(())
}

fn needs_quotes_scalar(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    if s.starts_with(char::is_whitespace) || s.ends_with(char::is_whitespace) {
        return true;
    }
    if matches!(s, "true" | "false" | "null") {
        return true;
    }
    if s == "-" || s.starts_with("- ") || s.starts_with('[') || s.starts_with('{') {
        return true;
    }
    if looks_like_number(s) {
        return true;
    }
    s.chars()
        .any(|c| matches!(c, ',' | ':' | '"' | '\\' | '\n' | '\r' | '\t') || c.is_control())
}

fn needs_quotes_key(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    if s.starts_with(char::is_whitespace) || s.ends_with(char::is_whitespace) {
        return true;
    }
    if s.starts_with('-') || s.starts_with('[') || s.starts_with('{') {
        return true;
    }
    s.chars().any(|c| {
        matches!(
            c,
            ',' | ':' | '"' | '\\' | '\n' | '\r' | '\t' | '[' | ']' | '{' | '}'
        ) || c.is_control()
    })
}

fn looks_like_number(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let rest = if bytes[0] == b'-' { &s[1..] } else { s };
    if rest.is_empty() {
        return false;
    }
    rest.parse::<i64>().is_ok() || rest.parse::<f64>().is_ok()
}

fn format_quoted_str(s: &str) -> String {
    let mut buf = String::with_capacity(s.len() + 2);
    buf.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => buf.push_str("\\\\"),
            '"' => buf.push_str("\\\""),
            '\n' => buf.push_str("\\n"),
            '\r' => buf.push_str("\\r"),
            '\t' => buf.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(buf, "\\u{:04x}", c as u32);
            }
            c => buf.push(c),
        }
    }
    buf.push('"');
    buf
}

fn format_key(key: &str) -> String {
    if needs_quotes_key(key) {
        format_quoted_str(key)
    } else {
        key.to_owned()
    }
}

fn format_scalar(value: &ToonValue) -> String {
    match value {
        ToonValue::Null => "null".to_owned(),
        ToonValue::Bool(true) => "true".to_owned(),
        ToonValue::Bool(false) => "false".to_owned(),
        ToonValue::Int(i) => i.to_string(),
        ToonValue::Float(f) => {
            if !f.is_finite() {
                "null".to_owned()
            } else if *f == 0.0 {
                "0".to_owned()
            } else {
                let mut s = f.to_string();
                if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                    s.push_str(".0");
                }
                s
            }
        }
        ToonValue::String(s) => {
            if needs_quotes_scalar(s) {
                format_quoted_str(s)
            } else {
                s.clone()
            }
        }
        ToonValue::Array(_) | ToonValue::Object(_) => String::new(),
    }
}

fn detect_tabular_columns(items: &[ToonValue]) -> Option<Vec<String>> {
    if items.is_empty() {
        return None;
    }
    let ToonValue::Object(first_fields) = &items[0] else {
        return None;
    };
    if first_fields.is_empty() {
        return None;
    }
    let cols: Vec<String> = first_fields.iter().map(|(k, _)| k.clone()).collect();
    for item in items {
        let ToonValue::Object(fields) = item else {
            return None;
        };
        if fields.len() != cols.len() {
            return None;
        }
        for (idx, (k, v)) in fields.iter().enumerate() {
            if k != &cols[idx] || !v.is_scalar() {
                return None;
            }
        }
    }
    Some(cols)
}

fn encode_root(value: &ToonValue, out: &mut String, max_bytes: usize) -> CoreResult<()> {
    match value {
        ToonValue::Object(fields) => {
            for (k, v) in fields {
                encode_field(k, v, 0, out, max_bytes)?;
            }
            Ok(())
        }
        ToonValue::Array(items) => encode_array(None, items, 0, out, max_bytes),
        scalar => {
            let s = format_scalar(scalar);
            push_bounded(out, &s, max_bytes)
        }
    }
}

fn check_toon_depth(depth: usize) -> CoreResult<()> {
    if depth > ToonValue::MAX_TOON_DEPTH {
        return Err(CoreError::BudgetExceeded {
            resource: "toon_depth",
            limit: ToonValue::MAX_TOON_DEPTH,
            observed: depth,
        });
    }
    Ok(())
}

fn encode_field(
    key: &str,
    value: &ToonValue,
    depth: usize,
    out: &mut String,
    max_bytes: usize,
) -> CoreResult<()> {
    check_toon_depth(depth)?;
    match value {
        ToonValue::Array(items) => encode_array(Some(key), items, depth, out, max_bytes),
        ToonValue::Object(children) => {
            push_newline(out, max_bytes)?;
            push_indent(out, depth, max_bytes)?;
            push_bounded(out, &format_key(key), max_bytes)?;
            push_bounded(out, ":", max_bytes)?;
            for (ck, cv) in children {
                encode_field(ck, cv, depth + 1, out, max_bytes)?;
            }
            Ok(())
        }
        scalar => {
            push_newline(out, max_bytes)?;
            push_indent(out, depth, max_bytes)?;
            push_bounded(out, &format_key(key), max_bytes)?;
            push_bounded(out, ": ", max_bytes)?;
            push_bounded(out, &format_scalar(scalar), max_bytes)
        }
    }
}

fn encode_array(
    key: Option<&str>,
    items: &[ToonValue],
    depth: usize,
    out: &mut String,
    max_bytes: usize,
) -> CoreResult<()> {
    check_toon_depth(depth)?;
    push_newline(out, max_bytes)?;
    push_indent(out, depth, max_bytes)?;
    if let Some(k) = key {
        push_bounded(out, &format_key(k), max_bytes)?;
    }
    let header_len = format!("[{}]", items.len());
    push_bounded(out, &header_len, max_bytes)?;

    if items.is_empty() {
        return push_bounded(out, ":", max_bytes);
    }

    if items.iter().all(ToonValue::is_scalar) {
        push_bounded(out, ": ", max_bytes)?;
        for (idx, item) in items.iter().enumerate() {
            if idx > 0 {
                push_bounded(out, ",", max_bytes)?;
            }
            push_bounded(out, &format_scalar(item), max_bytes)?;
        }
        return Ok(());
    }

    if let Some(cols) = detect_tabular_columns(items) {
        push_bounded(out, "{", max_bytes)?;
        for (idx, col) in cols.iter().enumerate() {
            if idx > 0 {
                push_bounded(out, ",", max_bytes)?;
            }
            push_bounded(out, &format_key(col), max_bytes)?;
        }
        push_bounded(out, "}:", max_bytes)?;
        for item in items {
            let ToonValue::Object(fields) = item else {
                unreachable!();
            };
            push_newline(out, max_bytes)?;
            push_indent(out, depth + 1, max_bytes)?;
            for (idx, (_, val)) in fields.iter().enumerate() {
                if idx > 0 {
                    push_bounded(out, ",", max_bytes)?;
                }
                push_bounded(out, &format_scalar(val), max_bytes)?;
            }
        }
        return Ok(());
    }

    push_bounded(out, ":", max_bytes)?;
    for item in items {
        encode_list_item(item, depth + 1, out, max_bytes)?;
    }
    Ok(())
}

fn encode_list_item(
    item: &ToonValue,
    depth: usize,
    out: &mut String,
    max_bytes: usize,
) -> CoreResult<()> {
    check_toon_depth(depth)?;
    match item {
        ToonValue::Object(fields) => {
            if fields.is_empty() {
                push_newline(out, max_bytes)?;
                push_indent(out, depth, max_bytes)?;
                return push_bounded(out, "-", max_bytes);
            }
            let (first_k, first_v) = &fields[0];
            match first_v {
                ToonValue::Array(sub) => {
                    push_newline(out, max_bytes)?;
                    push_indent(out, depth, max_bytes)?;
                    push_bounded(out, "- ", max_bytes)?;
                    encode_array_inline_after_prefix(first_k, sub, depth + 1, out, max_bytes)?;
                }
                ToonValue::Object(sub) => {
                    push_newline(out, max_bytes)?;
                    push_indent(out, depth, max_bytes)?;
                    push_bounded(out, "- ", max_bytes)?;
                    push_bounded(out, &format_key(first_k), max_bytes)?;
                    push_bounded(out, ":", max_bytes)?;
                    for (sk, sv) in sub {
                        encode_field(sk, sv, depth + 2, out, max_bytes)?;
                    }
                }
                scalar => {
                    push_newline(out, max_bytes)?;
                    push_indent(out, depth, max_bytes)?;
                    push_bounded(out, "- ", max_bytes)?;
                    push_bounded(out, &format_key(first_k), max_bytes)?;
                    push_bounded(out, ": ", max_bytes)?;
                    push_bounded(out, &format_scalar(scalar), max_bytes)?;
                }
            }
            for (k, v) in &fields[1..] {
                encode_field(k, v, depth + 1, out, max_bytes)?;
            }
            Ok(())
        }
        ToonValue::Array(sub) => {
            push_newline(out, max_bytes)?;
            push_indent(out, depth, max_bytes)?;
            push_bounded(out, "- ", max_bytes)?;
            encode_anon_array_inline_after_prefix(sub, depth, out, max_bytes)
        }
        scalar => {
            push_newline(out, max_bytes)?;
            push_indent(out, depth, max_bytes)?;
            push_bounded(out, "- ", max_bytes)?;
            push_bounded(out, &format_scalar(scalar), max_bytes)
        }
    }
}

fn encode_array_inline_after_prefix(
    key: &str,
    items: &[ToonValue],
    depth: usize,
    out: &mut String,
    max_bytes: usize,
) -> CoreResult<()> {
    push_bounded(out, &format_key(key), max_bytes)?;
    encode_anon_array_inline_after_prefix(items, depth, out, max_bytes)
}

fn encode_anon_array_inline_after_prefix(
    items: &[ToonValue],
    depth: usize,
    out: &mut String,
    max_bytes: usize,
) -> CoreResult<()> {
    let header_len = format!("[{}]", items.len());
    push_bounded(out, &header_len, max_bytes)?;
    if items.is_empty() {
        return push_bounded(out, ":", max_bytes);
    }
    if items.iter().all(ToonValue::is_scalar) {
        push_bounded(out, ": ", max_bytes)?;
        for (idx, item) in items.iter().enumerate() {
            if idx > 0 {
                push_bounded(out, ",", max_bytes)?;
            }
            push_bounded(out, &format_scalar(item), max_bytes)?;
        }
        return Ok(());
    }
    if let Some(cols) = detect_tabular_columns(items) {
        push_bounded(out, "{", max_bytes)?;
        for (idx, col) in cols.iter().enumerate() {
            if idx > 0 {
                push_bounded(out, ",", max_bytes)?;
            }
            push_bounded(out, &format_key(col), max_bytes)?;
        }
        push_bounded(out, "}:", max_bytes)?;
        for item in items {
            let ToonValue::Object(fields) = item else {
                unreachable!();
            };
            push_newline(out, max_bytes)?;
            push_indent(out, depth + 1, max_bytes)?;
            for (idx, (_, val)) in fields.iter().enumerate() {
                if idx > 0 {
                    push_bounded(out, ",", max_bytes)?;
                }
                push_bounded(out, &format_scalar(val), max_bytes)?;
            }
        }
        return Ok(());
    }
    push_bounded(out, ":", max_bytes)?;
    for item in items {
        encode_list_item(item, depth + 1, out, max_bytes)?;
    }
    Ok(())
}

/// Decodes a canonical TOON string back into a [`ToonValue`].
pub fn decode_toon(input: &str) -> CoreResult<ToonValue> {
    let mut lines = Vec::new();
    for (idx, raw_line) in input.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let spaces = raw_line.bytes().take_while(|&b| b == b' ').count();
        if raw_line.as_bytes().get(spaces) == Some(&b'\t') {
            return Err(CoreError::ParseError(format!(
                "TOON line {} uses tabs for indentation",
                idx + 1
            )));
        }
        if spaces % 2 != 0 {
            return Err(CoreError::ParseError(format!(
                "TOON line {} has odd indentation ({} spaces)",
                idx + 1,
                spaces
            )));
        }
        let depth = spaces / 2;
        check_toon_depth(depth)?;
        lines.push(Line {
            no: idx + 1,
            depth,
            text: raw_line[spaces..].trim_end(),
        });
    }

    if lines.is_empty() {
        return Ok(ToonValue::Object(Vec::new()));
    }

    if lines.len() == 1 && lines[0].depth == 0 {
        let txt = lines[0].text;
        if !txt.starts_with('[') && find_unquoted_colon(txt).is_none() {
            return parse_scalar_token(txt, lines[0].no);
        }
    }

    let mut pos = 0usize;
    if lines[0].depth == 0 && lines[0].text.starts_with('[') {
        let (_key, val) = parse_header_or_field(&lines, &mut pos, 0)?;
        if pos < lines.len() {
            return Err(CoreError::ParseError(format!(
                "unexpected trailing TOON content at line {}",
                lines[pos].no
            )));
        }
        return Ok(val);
    }

    let obj = parse_object_block(&lines, &mut pos, 0)?;
    if pos < lines.len() {
        return Err(CoreError::ParseError(format!(
            "unexpected trailing TOON content at line {}",
            lines[pos].no
        )));
    }
    Ok(ToonValue::Object(obj))
}

#[derive(Debug, Clone, Copy)]
struct Line<'a> {
    no: usize,
    depth: usize,
    text: &'a str,
}

fn parse_object_block(
    lines: &[Line<'_>],
    pos: &mut usize,
    expected_depth: usize,
) -> CoreResult<Vec<(String, ToonValue)>> {
    check_toon_depth(expected_depth)?;
    let mut entries = Vec::new();
    while *pos < lines.len() {
        let line = lines[*pos];
        if line.depth < expected_depth {
            break;
        }
        if line.depth > expected_depth {
            return Err(CoreError::ParseError(format!(
                "unexpected TOON indentation at line {}",
                line.no
            )));
        }
        if line.text.starts_with("- ") || line.text == "-" {
            break;
        }
        let (key, val) = parse_header_or_field(lines, pos, expected_depth)?;
        let key_str = key.ok_or_else(|| {
            CoreError::ParseError(format!("expected object key at line {}", line.no))
        })?;
        entries.push((key_str, val));
    }
    Ok(entries)
}

enum HeaderKind {
    KeyField {
        key: String,
    },
    Array {
        key: Option<String>,
        count: usize,
        cols: Option<Vec<String>>,
    },
}

fn parse_header_prefix(text: &str, line_no: usize) -> CoreResult<(HeaderKind, &str)> {
    let colon_idx = find_unquoted_colon(text).ok_or_else(|| {
        CoreError::ParseError(format!("missing ':' in TOON line {line_no}: {text}"))
    })?;
    let lhs = text[..colon_idx].trim();
    let rhs = text[colon_idx + 1..].trim_start();

    if lhs.ends_with(']') || lhs.ends_with('}') {
        let (cols, before_cols) = if lhs.ends_with('}') {
            let open_brace = find_matching_unquoted_open(lhs, b'{', b'}').ok_or_else(|| {
                CoreError::ParseError(format!("malformed column braces at line {line_no}"))
            })?;
            let cols_raw = &lhs[open_brace + 1..lhs.len() - 1];
            let cols = split_unquoted_csv(cols_raw, line_no)?
                .into_iter()
                .map(|c| parse_key_token(c.trim(), line_no))
                .collect::<CoreResult<Vec<_>>>()?;
            (Some(cols), lhs[..open_brace].trim_end())
        } else {
            (None, lhs)
        };

        if !before_cols.ends_with(']') {
            return Err(CoreError::ParseError(format!(
                "malformed array header at line {line_no}"
            )));
        }
        let open_br = find_matching_unquoted_open(before_cols, b'[', b']').ok_or_else(|| {
            CoreError::ParseError(format!("malformed array length brackets at line {line_no}"))
        })?;
        let count_str = before_cols[open_br + 1..before_cols.len() - 1].trim();
        let count = count_str.parse::<usize>().map_err(|_| {
            CoreError::ParseError(format!(
                "invalid array length '{count_str}' at line {line_no}"
            ))
        })?;
        let key_part = before_cols[..open_br].trim();
        let key = if key_part.is_empty() {
            None
        } else {
            Some(parse_key_token(key_part, line_no)?)
        };
        return Ok((HeaderKind::Array { key, count, cols }, rhs));
    }

    let key = parse_key_token(lhs, line_no)?;
    Ok((HeaderKind::KeyField { key }, rhs))
}

fn parse_header_or_field(
    lines: &[Line<'_>],
    pos: &mut usize,
    depth: usize,
) -> CoreResult<(Option<String>, ToonValue)> {
    check_toon_depth(depth)?;
    let line = lines[*pos];
    *pos += 1;
    let (kind, rhs) = parse_header_prefix(line.text, line.no)?;
    match kind {
        HeaderKind::KeyField { key } => {
            if rhs.is_empty() {
                let children = parse_object_block(lines, pos, depth + 1)?;
                Ok((Some(key), ToonValue::Object(children)))
            } else {
                let val = parse_scalar_token(rhs, line.no)?;
                Ok((Some(key), val))
            }
        }
        HeaderKind::Array { key, count, cols } => {
            let val = parse_array_body(lines, pos, depth, line.no, count, cols, rhs)?;
            Ok((key, val))
        }
    }
}

fn parse_array_body(
    lines: &[Line<'_>],
    pos: &mut usize,
    depth: usize,
    header_line_no: usize,
    count: usize,
    cols: Option<Vec<String>>,
    rhs: &str,
) -> CoreResult<ToonValue> {
    if count == 0 && rhs.is_empty() && cols.is_none() {
        return Ok(ToonValue::Array(Vec::new()));
    }

    if let Some(col_names) = cols {
        if !rhs.is_empty() {
            return Err(CoreError::ParseError(format!(
                "tabular header at line {header_line_no} must not have inline values"
            )));
        }
        let remaining = lines.len().saturating_sub(*pos);
        if count > remaining || count > ToonValue::MAX_TOON_NODES {
            return Err(CoreError::ParseError(format!(
                "tabular array at line {header_line_no} declared [{count}] rows, only {remaining} lines remain"
            )));
        }
        let mut rows = Vec::with_capacity(count.min(4096));
        for row_idx in 0..count {
            if *pos >= lines.len() || lines[*pos].depth != depth + 1 {
                return Err(CoreError::ParseError(format!(
                    "expected {} tabular rows after line {header_line_no}, got {row_idx}",
                    count
                )));
            }
            let row_line = lines[*pos];
            *pos += 1;
            let cells = split_unquoted_csv(row_line.text, row_line.no)?;
            if cells.len() != col_names.len() {
                return Err(CoreError::ParseError(format!(
                    "tabular row at line {} has {} cells, expected {}",
                    row_line.no,
                    cells.len(),
                    col_names.len()
                )));
            }
            let mut obj = Vec::with_capacity(col_names.len());
            for (c_name, cell_raw) in col_names.iter().zip(cells) {
                obj.push((
                    c_name.clone(),
                    parse_scalar_token(cell_raw.trim(), row_line.no)?,
                ));
            }
            rows.push(ToonValue::Object(obj));
        }
        return Ok(ToonValue::Array(rows));
    }

    if !rhs.is_empty() {
        let parts = split_unquoted_csv(rhs, header_line_no)?;
        if parts.len() != count {
            return Err(CoreError::ParseError(format!(
                "inline array at line {header_line_no} declared [{count}] items, found {}",
                parts.len()
            )));
        }
        if count > ToonValue::MAX_TOON_NODES {
            return Err(CoreError::BudgetExceeded {
                resource: "toon_array_len",
                limit: ToonValue::MAX_TOON_NODES,
                observed: count,
            });
        }
        let mut items = Vec::with_capacity(count.min(parts.len()).min(4096));
        for p in parts {
            items.push(parse_scalar_token(p.trim(), header_line_no)?);
        }
        return Ok(ToonValue::Array(items));
    }

    let remaining = lines.len().saturating_sub(*pos);
    if count > remaining || count > ToonValue::MAX_TOON_NODES {
        return Err(CoreError::ParseError(format!(
            "list array at line {header_line_no} declared [{count}] items, only {remaining} lines remain"
        )));
    }
    let mut items = Vec::with_capacity(count.min(4096));
    for idx in 0..count {
        if *pos >= lines.len() || lines[*pos].depth != depth + 1 {
            return Err(CoreError::ParseError(format!(
                "expected {count} list items after line {header_line_no}, got {idx}"
            )));
        }
        let item_line = lines[*pos];
        if item_line.text != "-" && !item_line.text.starts_with("- ") {
            return Err(CoreError::ParseError(format!(
                "expected '-' list item at line {}",
                item_line.no
            )));
        }
        items.push(parse_list_item(lines, pos, depth + 1)?);
    }
    Ok(ToonValue::Array(items))
}

fn parse_list_item(lines: &[Line<'_>], pos: &mut usize, depth: usize) -> CoreResult<ToonValue> {
    check_toon_depth(depth)?;
    let line = lines[*pos];
    *pos += 1;
    if line.text == "-" {
        return Ok(ToonValue::Object(Vec::new()));
    }
    let rest = line.text[2..].trim_start();
    if rest.starts_with('[') || find_unquoted_colon(rest).is_some() {
        let (kind, rhs) = parse_header_prefix(rest, line.no)?;
        match kind {
            HeaderKind::Array {
                key: None,
                count,
                cols,
            } => parse_array_body(lines, pos, depth, line.no, count, cols, rhs),
            HeaderKind::Array {
                key: Some(k),
                count,
                cols,
            } => {
                let first_val = parse_array_body(lines, pos, depth + 1, line.no, count, cols, rhs)?;
                let mut fields = vec![(k, first_val)];
                fields.extend(parse_object_block(lines, pos, depth + 1)?);
                Ok(ToonValue::Object(fields))
            }
            HeaderKind::KeyField { key } => {
                let first_val = if rhs.is_empty() {
                    ToonValue::Object(parse_object_block(lines, pos, depth + 2)?)
                } else {
                    parse_scalar_token(rhs, line.no)?
                };
                let mut fields = vec![(key, first_val)];
                fields.extend(parse_object_block(lines, pos, depth + 1)?);
                Ok(ToonValue::Object(fields))
            }
        }
    } else {
        parse_scalar_token(rest, line.no)
    }
}

fn find_unquoted_colon(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            continue;
        }
        if b == b'"' {
            in_quotes = true;
        } else if b == b':' {
            return Some(idx);
        }
    }
    None
}

fn find_matching_unquoted_open(s: &str, open: u8, close: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.last() != Some(&close) {
        return None;
    }
    let mut in_quotes = false;
    let mut escaped = false;
    let mut last_open = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            continue;
        }
        if b == b'"' {
            in_quotes = true;
        } else if b == open {
            last_open = Some(idx);
        }
    }
    if in_quotes { None } else { last_open }
}

fn split_unquoted_csv(s: &str, line_no: usize) -> CoreResult<Vec<&str>> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            continue;
        }
        if b == b'"' {
            in_quotes = true;
        } else if b == b',' {
            out.push(&s[start..idx]);
            start = idx + 1;
        }
    }
    if in_quotes || escaped {
        return Err(CoreError::ParseError(format!(
            "unterminated quoted string at line {line_no}"
        )));
    }
    out.push(&s[start..]);
    Ok(out)
}

fn unquote_str(s: &str, line_no: usize) -> CoreResult<String> {
    if s.len() < 2 || !s.starts_with('"') || !s.ends_with('"') {
        return Err(CoreError::ParseError(format!(
            "invalid quoted string at line {line_no}"
        )));
    }
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(esc) = chars.next() else {
            return Err(CoreError::ParseError(format!(
                "dangling escape at line {line_no}"
            )));
        };
        match esc {
            '\\' => out.push('\\'),
            '"' => out.push('"'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'u' => {
                let mut hex = String::with_capacity(4);
                for _ in 0..4 {
                    let Some(h) = chars.next() else {
                        return Err(CoreError::ParseError(format!(
                            "truncated unicode escape at line {line_no}"
                        )));
                    };
                    hex.push(h);
                }
                let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                    CoreError::ParseError(format!(
                        "invalid unicode escape '\\u{hex}' at line {line_no}"
                    ))
                })?;
                let c = char::from_u32(code).ok_or_else(|| {
                    CoreError::ParseError(format!(
                        "invalid unicode scalar U+{code:04X} at line {line_no}"
                    ))
                })?;
                out.push(c);
            }
            other => {
                return Err(CoreError::ParseError(format!(
                    "unsupported escape '\\{other}' at line {line_no}"
                )));
            }
        }
    }
    Ok(out)
}

fn parse_key_token(s: &str, line_no: usize) -> CoreResult<String> {
    let trimmed = s.trim();
    if trimmed.starts_with('"') {
        unquote_str(trimmed, line_no)
    } else if trimmed.is_empty() {
        Err(CoreError::ParseError(format!(
            "empty TOON key at line {line_no}"
        )))
    } else {
        Ok(trimmed.to_owned())
    }
}

fn parse_scalar_token(s: &str, line_no: usize) -> CoreResult<ToonValue> {
    let trimmed = s.trim();
    if trimmed.starts_with('"') {
        return Ok(ToonValue::String(unquote_str(trimmed, line_no)?));
    }
    match trimmed {
        "null" => Ok(ToonValue::Null),
        "true" => Ok(ToonValue::Bool(true)),
        "false" => Ok(ToonValue::Bool(false)),
        _ => {
            if let Ok(i) = trimmed.parse::<i64>() {
                Ok(ToonValue::Int(i))
            } else if (trimmed.contains('.') || trimmed.contains('e') || trimmed.contains('E'))
                && let Ok(f) = trimmed.parse::<f64>()
                && f.is_finite()
            {
                Ok(ToonValue::Float(f))
            } else {
                Ok(ToonValue::String(trimmed.to_owned()))
            }
        }
    }
}

/// Converts a [`ProjectedDocument`] into a canonical [`ToonValue`] object.
pub fn projected_to_toon_value(doc: &ProjectedDocument, url: &str) -> ToonValue {
    let mut fields = Vec::with_capacity(5);
    fields.push(("url".to_owned(), ToonValue::String(url.to_owned())));
    if let Some(ref title) = doc.title {
        let trimmed = title.trim();
        if !trimmed.is_empty() {
            fields.push(("title".to_owned(), ToonValue::String(trimmed.to_owned())));
        }
    }

    let chunk_rows: Vec<ToonValue> = doc
        .chunks
        .iter()
        .filter(|c| !c.text.trim().is_empty())
        .map(|c| {
            ToonValue::Object(vec![
                (
                    "role".to_owned(),
                    ToonValue::String(c.role.as_str().to_owned()),
                ),
                (
                    "text".to_owned(),
                    ToonValue::String(c.text.trim().to_owned()),
                ),
            ])
        })
        .collect();
    fields.push(("chunks".to_owned(), ToonValue::Array(chunk_rows)));

    if !doc.tables.is_empty() {
        let table_rows: Vec<ToonValue> = doc
            .tables
            .iter()
            .map(|t| {
                let preview = t
                    .cells
                    .iter()
                    .take(16)
                    .map(|c| c.text.trim())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" | ");
                ToonValue::Object(vec![
                    ("table_id".to_owned(), ToonValue::Int(i64::from(t.table_id))),
                    ("rows".to_owned(), ToonValue::Int(i64::from(t.rows))),
                    ("cols".to_owned(), ToonValue::Int(i64::from(t.cols))),
                    (
                        "caption".to_owned(),
                        ToonValue::String(t.caption.clone().unwrap_or_default()),
                    ),
                    ("cells".to_owned(), ToonValue::String(preview)),
                ])
            })
            .collect();
        fields.push(("tables".to_owned(), ToonValue::Array(table_rows)));
    }

    if !doc.links.is_empty() {
        let link_vals = doc
            .links
            .iter()
            .map(|l| ToonValue::String(l.clone()))
            .collect();
        fields.push(("links".to_owned(), ToonValue::Array(link_vals)));
    }

    ToonValue::Object(fields)
}

/// Converts a [`ProjectedDocument`] into a canonical TOON string (`--format toon`).
pub fn to_toon_string(doc: &ProjectedDocument, url: &str) -> String {
    let val = projected_to_toon_value(doc, url);
    encode_toon(&val)
}

/// Converts a [`ProjectedDocument`] into a canonical TOON string with an output byte limit.
pub fn to_toon_string_with_limit(
    doc: &ProjectedDocument,
    url: &str,
    max_bytes: usize,
) -> CoreResult<String> {
    let val = projected_to_toon_value(doc, url);
    encode_toon_with_limit(&val, max_bytes)
}

/// Alias matching existing `athena-mcp` / `athena-cli` `render_projected_toon` signature.
pub fn render_projected_toon(
    doc: &ProjectedDocument,
    url: &str,
    max_bytes: usize,
) -> CoreResult<String> {
    to_toon_string_with_limit(doc, url, max_bytes)
}

/// Converts a [`DocumentOutput`] into canonical TOON format.
pub fn document_output_to_toon(doc: &DocumentOutput) -> String {
    let mut fields = Vec::with_capacity(5);
    fields.push(("url".to_owned(), ToonValue::String(doc.url.clone())));
    if let Some(ref title) = doc.title {
        let trimmed = title.trim();
        if !trimmed.is_empty() {
            fields.push(("title".to_owned(), ToonValue::String(trimmed.to_owned())));
        }
    }
    let chunk_rows: Vec<ToonValue> = doc
        .chunks
        .iter()
        .filter(|c| !c.text.trim().is_empty())
        .map(|c| {
            ToonValue::Object(vec![
                ("node_id".to_owned(), ToonValue::Int(i64::from(c.node_id))),
                (
                    "role".to_owned(),
                    ToonValue::String(c.role.as_str().to_owned()),
                ),
                (
                    "text".to_owned(),
                    ToonValue::String(c.text.trim().to_owned()),
                ),
            ])
        })
        .collect();
    fields.push(("chunks".to_owned(), ToonValue::Array(chunk_rows)));
    if !doc.links.is_empty() {
        fields.push((
            "links".to_owned(),
            ToonValue::Array(doc.links.iter().cloned().map(ToonValue::String).collect()),
        ));
    }
    encode_toon(&ToonValue::Object(fields))
}

/// Converts a [`ParsedDocument`] into canonical TOON format.
pub fn parsed_document_to_toon(doc: &ParsedDocument) -> String {
    let mut fields = Vec::with_capacity(4);
    if let Some(ref title) = doc.title {
        let trimmed = title.trim();
        if !trimmed.is_empty() {
            fields.push(("title".to_owned(), ToonValue::String(trimmed.to_owned())));
        }
    }
    let chunk_rows: Vec<ToonValue> = doc
        .chunks
        .iter()
        .filter(|c| !c.text.trim().is_empty())
        .map(|c| {
            ToonValue::Object(vec![
                ("node_id".to_owned(), ToonValue::Int(i64::from(c.node_id))),
                (
                    "role".to_owned(),
                    ToonValue::String(c.role.as_str().to_owned()),
                ),
                (
                    "text".to_owned(),
                    ToonValue::String(c.text.trim().to_owned()),
                ),
            ])
        })
        .collect();
    fields.push(("chunks".to_owned(), ToonValue::Array(chunk_rows)));
    if !doc.links.is_empty() {
        fields.push((
            "links".to_owned(),
            ToonValue::Array(doc.links.iter().cloned().map(ToonValue::String).collect()),
        ));
    }
    encode_toon(&ToonValue::Object(fields))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProjectionOptions;
    use crate::projection::project_html;
    use proptest::prelude::*;
    use url::Url;

    #[test]
    fn toon_tabular_and_nested_roundtrip_and_escaping() {
        let doc = ToonValue::Object(vec![
            (
                "url".to_owned(),
                ToonValue::String("https://example.com/a:b".to_owned()),
            ),
            ("count".to_owned(), ToonValue::Int(2)),
            ("active".to_owned(), ToonValue::Bool(true)),
            (
                "tags".to_owned(),
                ToonValue::Array(vec![
                    ToonValue::String("rust".to_owned()),
                    ToonValue::String("a,b".to_owned()),
                    ToonValue::String("true".to_owned()),
                ]),
            ),
            (
                "meta".to_owned(),
                ToonValue::Object(vec![
                    (
                        "note".to_owned(),
                        ToonValue::String("line1\nline2 \"q\"".to_owned()),
                    ),
                    ("empty".to_owned(), ToonValue::String(String::new())),
                ]),
            ),
            (
                "rows".to_owned(),
                ToonValue::Array(vec![
                    ToonValue::Object(vec![
                        ("id".to_owned(), ToonValue::Int(1)),
                        (
                            "label".to_owned(),
                            ToonValue::String("hello, world".to_owned()),
                        ),
                    ]),
                    ToonValue::Object(vec![
                        ("id".to_owned(), ToonValue::Int(2)),
                        ("label".to_owned(), ToonValue::String("42".to_owned())),
                    ]),
                ]),
            ),
        ]);

        let encoded = encode_toon(&doc);
        assert!(encoded.contains("rows[2]{id,label}:"));
        assert!(encoded.contains("\"hello, world\""));
        assert!(encoded.contains("\"42\""));
        assert!(encoded.contains("\\n"));

        let decoded = decode_toon(&encoded).expect("decode toon");
        assert_eq!(decoded, doc);
    }

    #[test]
    fn toon_achieves_substantial_token_savings_over_json() {
        let mut html = String::from("<html><head><title>Bench Doc</title></head><body><main>");
        for i in 0..40 {
            html.push_str(&format!(
                "<p>Row {i} analytical payload with structured facts and citations.</p>"
            ));
        }
        html.push_str("</main></body></html>");

        let url = Url::parse("https://example.com/doc").expect("url");
        let projected = project_html(&html, &url, &ProjectionOptions::default()).expect("project");
        let toon_str = to_toon_string(&projected, url.as_str());
        let chunks_json: Vec<crate::types::Chunk> =
            projected.chunks.iter().map(|c| c.to_chunk()).collect();
        let json_str = serde_json::to_string(&chunks_json).expect("json");

        assert!(
            toon_str.len() * 2 < json_str.len(),
            "expected >50% size/token reduction: toon={} json={}",
            toon_str.len(),
            json_str.len()
        );

        let decoded = decode_toon(&toon_str).expect("projected toon must decode cleanly");
        assert!(matches!(decoded, ToonValue::Object(_)));
    }

    fn arb_scalar() -> impl Strategy<Value = ToonValue> {
        prop_oneof![
            Just(ToonValue::Null),
            any::<bool>().prop_map(ToonValue::Bool),
            (-1_000_000i64..1_000_000i64).prop_map(ToonValue::Int),
            "[ -~\\n\\t]{0,32}".prop_map(ToonValue::String),
        ]
    }

    fn arb_toon_value() -> impl Strategy<Value = ToonValue> {
        let leaf = arb_scalar();
        leaf.prop_recursive(3, 32, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..5).prop_map(ToonValue::Array),
                prop::collection::vec(("[a-zA-Z_][a-zA-Z0-9_]{0,12}", inner), 1..5).prop_map(
                    |entries| {
                        let mut dedup = Vec::new();
                        let mut seen = std::collections::HashSet::new();
                        for (k, v) in entries {
                            if seen.insert(k.clone()) {
                                dedup.push((k, v));
                            }
                        }
                        ToonValue::Object(dedup)
                    }
                ),
            ]
        })
    }

    #[test]
    fn rev3_toon_try_conversions_reject_depth_65_and_accept_depth_64() {
        let mut j_ok = JsonValue::Bool(true);
        for _ in 0..ToonValue::MAX_TOON_DEPTH {
            j_ok = JsonValue::Array(vec![j_ok]);
        }
        let t_ok = ToonValue::try_from_json(&j_ok).expect("depth 64 must succeed");
        assert_eq!(t_ok.try_to_json().expect("to_json depth 64"), j_ok);

        let j_deep = JsonValue::Array(vec![j_ok]);
        assert!(matches!(
            ToonValue::try_from_json(&j_deep),
            Err(CoreError::BudgetExceeded { .. })
        ));
        assert!(matches!(
            ToonValue::from_serialize(&j_deep),
            Err(CoreError::BudgetExceeded { .. })
        ));
        let t_deep = ToonValue::Array(vec![t_ok]);
        assert!(matches!(
            t_deep.try_to_json(),
            Err(CoreError::BudgetExceeded { .. })
        ));
    }

    proptest! {
        #[test]
        fn prop_toon_roundtrip(val in arb_toon_value()) {
            let encoded = encode_toon(&val);
            let decoded = decode_toon(&encoded).map_err(|e| TestCaseError::fail(format!("{e}: {encoded}")))?;
            prop_assert_eq!(decoded, val);
        }
    }
    #[test]
    fn try_json_roundtrip_and_node_cap_before_alloc() {
        let arr: Vec<JsonValue> = (0..100).map(JsonValue::from).collect();
        let json = JsonValue::Array(arr);
        let tv = ToonValue::try_from_json(&json).expect("100-item array fits");
        assert_eq!(tv.try_to_json().expect("round-trip"), json);

        let over = JsonValue::Array(vec![JsonValue::Null; ToonValue::MAX_TOON_NODES + 1]);
        let err = ToonValue::try_from_json(&over).expect_err("oversize JSON array rejected");
        assert!(matches!(
            err,
            CoreError::BudgetExceeded {
                resource: "toon_nodes",
                limit: ToonValue::MAX_TOON_NODES,
                ..
            }
        ));

        let over_tv = ToonValue::Array(vec![ToonValue::Null; ToonValue::MAX_TOON_NODES + 1]);
        let err2 = over_tv
            .try_to_json()
            .expect_err("oversize ToonValue array rejected");
        assert!(matches!(
            err2,
            CoreError::BudgetExceeded {
                resource: "toon_nodes",
                limit: ToonValue::MAX_TOON_NODES,
                ..
            }
        ));
    }
}
