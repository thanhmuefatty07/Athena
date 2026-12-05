use crate::{
    config::ParseBudget,
    error::{CoreError, CoreResult},
    table::CompactGroundedTable,
    types::Chunk,
};
use serde::{Deserialize, Serialize};
use url::Url;

/// Raw structured output emitted by an [`HtmlParserBackend`] before rendering/ranking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedDocument {
    pub title: Option<String>,
    pub chunks: Vec<Chunk>,
    pub links: Vec<String>,
    pub tables: Vec<CompactGroundedTable>,
    pub parse_warnings: usize,
    pub detected_charset: Option<String>,
    pub backend_name: String,
}

/// Pluggable HTML5 parser backend contract (`html5ever` default, optional `athena-lexbor-ffi`).
pub trait HtmlParserBackend: Send + Sync {
    fn name(&self) -> &'static str;

    fn parse_html(
        &self,
        html: &str,
        base_url: &Url,
        budget: &ParseBudget,
    ) -> CoreResult<ParsedDocument>;

    /// Decodes raw HTTP bytes via BOM / `Content-Type` charset / UTF-8 fallback and parses HTML.
    fn parse_bytes(
        &self,
        bytes: &[u8],
        content_type: Option<&str>,
        base_url: &Url,
        budget: &ParseBudget,
    ) -> CoreResult<ParsedDocument> {
        if bytes.len() > budget.max_html_bytes {
            return Err(CoreError::BudgetExceeded {
                resource: "html_bytes",
                limit: budget.max_html_bytes,
                observed: bytes.len(),
            });
        }
        let (decoded, charset_label) = decode_html_bytes(bytes, content_type);
        let mut parsed = self.parse_html(&decoded, base_url, budget)?;
        parsed.detected_charset = Some(charset_label);
        Ok(parsed)
    }
}

/// Decodes raw bytes using BOM sniffing first, then HTTP `charset=` parameter, defaulting to UTF-8.
pub fn decode_html_bytes(bytes: &[u8], content_type: Option<&str>) -> (String, String) {
    if let Some((enc, bom_len)) = encoding_rs::Encoding::for_bom(bytes) {
        let (cow, _, _) = enc.decode(&bytes[bom_len..]);
        return (cow.into_owned(), enc.name().to_owned());
    }
    if let Some(ct) = content_type
        && let Some(label) = extract_charset_param(ct)
        && let Some(enc) = encoding_rs::Encoding::for_label(label.as_bytes())
    {
        let (cow, _, _) = enc.decode(bytes);
        return (cow.into_owned(), enc.name().to_owned());
    }
    let (cow, _, _) = encoding_rs::UTF_8.decode(bytes);
    (cow.into_owned(), "UTF-8".to_owned())
}

fn extract_charset_param(content_type: &str) -> Option<&str> {
    for param in content_type.split(';').skip(1) {
        let trimmed = param.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("charset")
        {
            let value = v.trim().trim_matches('"').trim_matches('\'');
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}
