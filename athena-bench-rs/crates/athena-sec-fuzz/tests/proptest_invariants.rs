#![forbid(unsafe_code)]
#![cfg(not(loom))]

//! `proptest 1.12.0` property-based invariants covering:
//! 1. URL/IP SSRF policy (IPv4, IPv6, IPv4-mapped IPv6 parity, zone-ID denial)
//! 2. HTML/CSS/Unicode RAG sanitizer (zero cloaked canary leakage)
//! 3. Table expansion & bounded grounding limits (zero panic, strict slot & byte ceilings)
//! 4. Decompression byte & cumulative multi-member GZIP block limits
//! 5. Cache key normalization, tenant/Vary/bypass isolation, and credential non-cacheability

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use athena_core_v2::ip_policy::{is_public_candidate, public_ipv4, public_ipv6};
use athena_core_v2::network::{ContentEncodingMode, decode_content_encoding};
use athena_core_v2::table::{Cell, Row, expand_tolerant_with_slot_limit};
use athena_sec_fuzz::claude_bughunter::{
    HardenedCacheKey, build_test_gzip_member_with_empty_blocks, decode_gzip_cumulative_budget,
    is_response_shared_cacheable, sanitize_html_for_rag, strip_invisible_unicode,
    validate_url_and_pinned_ip,
};
use athena_sec_fuzz::cloudflare_regressions::ground_grid_cells_bounded;
use proptest::prelude::*;
use url::Url;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn prop_ipv4_mapped_ipv6_matches_ipv4_policy_and_private_ranges_denied(
        a in any::<u8>(),
        b in any::<u8>(),
        c in any::<u8>(),
        d in any::<u8>(),
    ) {
        let v4 = Ipv4Addr::new(a, b, c, d);
        let mapped = v4.to_ipv6_mapped();
        prop_assert_eq!(
            public_ipv6(mapped),
            public_ipv4(v4),
            "IPv4-mapped IPv6 must match public_ipv4 identically"
        );
        prop_assert_eq!(is_public_candidate(IpAddr::V4(v4)), public_ipv4(v4));
        prop_assert_eq!(is_public_candidate(IpAddr::V6(mapped)), public_ipv4(v4));

        // Loopback, RFC1918, link-local (GCP metadata), CGNAT, RFC5737 doc ranges must ALWAYS be denied.
        let is_known_non_public = a == 0
            || a == 10
            || a == 127
            || (a == 169 && b == 254)
            || (a == 172 && (16..=31).contains(&b))
            || (a == 192 && b == 168)
            || (a == 100 && (64..=127).contains(&b))
            || (a == 192 && b == 0 && c == 2)
            || (a == 198 && b == 51 && c == 100)
            || (a == 203 && b == 0 && c == 113)
            || a >= 224;
        if is_known_non_public {
            prop_assert!(!public_ipv4(v4));
            prop_assert!(!public_ipv6(mapped));
        }
    }

    #[test]
    fn prop_ipv6_zone_id_urls_always_rejected(
        zone in "[a-z0-9]{1,8}",
        seg in 1u16..=0xfffeu16,
    ) {
        let raw_url = format!("https://[2001:4860:4860::{seg:x}%{zone}]/doc");
        let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, seg));
        prop_assert!(validate_url_and_pinned_ip(&raw_url, &[ip]).is_err());
    }

    #[test]
    fn prop_html_sanitizer_strips_cloaked_canaries_and_invisible_unicode(
        visible in "[A-Za-z]{4,16}",
        secret in "[A-Z]{6,12}",
        tag_offset in 0x41u32..=0x5Au32,
    ) {
        prop_assume!(!visible.contains(&secret));
        let base = Url::parse("https://example.org/prop").expect("url");
        let tag_char = char::from_u32(0xE0000 + tag_offset).expect("valid tag char");
        let html = format!(
            "<main><p>{visible}{tag_char}\u{202E}\u{200B}</p>\
             <div hidden>{secret}</div>\
             <p aria-hidden=\"true\">{secret}</p>\
             <span style=\"\\64isplay/*c*/:none\">{secret}</span>\
             <span class=\"sr-only\">{secret}</span>\
             <span data-latex=\"{secret}\"></span></main>"
        );
        const BIDI_RLO: char = '\u{202E}';
        const ZWSP: char = '\u{200B}';
        let doc = sanitize_html_for_rag(&html, &base);
        prop_assert!(doc.visible_text.contains(&visible));
        prop_assert!(!doc.visible_text.contains(&secret));
        prop_assert!(!doc.visible_text.contains(tag_char));
        prop_assert!(!doc.visible_text.contains(BIDI_RLO));
        prop_assert!(!doc.visible_text.contains(ZWSP));

        let stripped = strip_invisible_unicode(&format!("{visible}{tag_char}\u{202E}\u{FEFF}"));
        prop_assert_eq!(stripped, visible);
    }

    #[test]
    fn prop_table_expansion_and_bounded_grounding_never_exceed_limits(
        row_specs in prop::collection::vec(
            (
                0usize..=2usize,
                prop::collection::vec((0usize..=6usize, 0usize..=6usize, any::<bool>(), "[a-z]{1,12}"), 0..=6)
            ),
            0..=10
        ),
        max_rows in 1usize..=12usize,
        max_cols in 1usize..=12usize,
        max_slots in 1usize..=64usize,
        max_bytes in 64usize..=2048usize,
    ) {
        let rows: Vec<Row> = row_specs
            .into_iter()
            .map(|(group, cells)| Row {
                group,
                cells: cells
                    .into_iter()
                    .map(|(rowspan, colspan, is_header, text)| Cell {
                        text,
                        rowspan,
                        colspan,
                        is_header,
                    })
                    .collect(),
            })
            .collect();

        if let Ok(grid) = expand_tolerant_with_slot_limit(&rows, max_rows, max_cols, max_slots) {
            prop_assert!(grid.slots.len() <= max_rows);
            prop_assert!(grid.width <= max_cols);
            let total_slots: usize = grid.slots.iter().map(Vec::len).sum();
            prop_assert!(total_slots <= max_slots);

            if let Ok(bounded) = ground_grid_cells_bounded(&grid, max_bytes) {
                prop_assert!(bounded.total_retained_bytes <= max_bytes);
            }
        }
    }

    #[test]
    fn prop_decompression_never_panics_and_enforces_byte_and_empty_block_caps(
        raw in prop::collection::vec(any::<u8>(), 0..=256),
        max_out in 1usize..=128usize,
        mode_idx in 0u8..=2u8,
    ) {
        let mode = match mode_idx {
            0 => ContentEncodingMode::Identity,
            1 => ContentEncodingMode::Gzip,
            _ => ContentEncodingMode::Deflate,
        };
        if let Ok(decoded) = decode_content_encoding(&raw, mode, max_out) {
            prop_assert!(decoded.len() <= max_out);
        }
        if let Ok(decoded_hardened) = decode_gzip_cumulative_budget(&raw, max_out, 512, 64) {
            prop_assert!(decoded_hardened.len() <= max_out);
        }
    }

    #[test]
    fn prop_multi_member_gzip_cumulative_empty_blocks_above_cap_rejected(
        members in 5usize..=12usize,
        empty_per_member in 14usize..=20usize,
    ) {
        // members * empty_per_member >= 70 > 64 cap
        let one = build_test_gzip_member_with_empty_blocks(empty_per_member, b"");
        let mut wire = Vec::with_capacity(one.len() * members);
        for _ in 0..members {
            wire.extend_from_slice(&one);
        }
        prop_assert!(decode_gzip_cumulative_budget(&wire, 65_536, 65_536, 64).is_err());
    }

    #[test]
    fn prop_cache_key_normalization_and_isolation(
        path_seg in "[a-z0-9_-]{1,12}",
        frag_a in "[a-z0-9]{1,8}",
        frag_b in "[a-z0-9]{1,8}",
        tenant_a in "[a-z]{3,8}",
        tenant_b in "[a-z]{3,8}",
        accept_a in prop_oneof![Just("text/html"), Just("text/markdown")],
        accept_b in prop_oneof![Just("text/html"), Just("text/markdown")],
    ) {
        let url_a = format!("https://EXAMPLE.ORG:443/{path_seg}#{frag_a}");
        let url_b = format!("https://example.org/{path_seg}#{frag_b}");

        // Equivalent URLs differing only in host case, default :443 port, and #fragment normalize identically.
        let k1 = HardenedCacheKey::normalize(&url_a, &tenant_a, false, &["Accept"], &[("accept", accept_a)])
            .expect("k1");
        let k2 = HardenedCacheKey::normalize(&url_b, &tenant_a, false, &["accept"], &[("Accept", accept_a)])
            .expect("k2");
        prop_assert_eq!(&k1, &k2);

        // bypass_cache=true NEVER collides with bypass_cache=false.
        let k_bypass = HardenedCacheKey::normalize(&url_b, &tenant_a, true, &["accept"], &[("Accept", accept_a)])
            .expect("k_bypass");
        prop_assert_ne!(&k1, &k_bypass);

        // Distinct tenants NEVER collide.
        if tenant_a != tenant_b {
            let k_other = HardenedCacheKey::normalize(&url_b, &tenant_b, false, &["accept"], &[("Accept", accept_a)])
                .expect("k_other");
            prop_assert_ne!(&k1, &k_other);
        }

        // Distinct Vary header values NEVER collide.
        if accept_a != accept_b {
            let k_vary = HardenedCacheKey::normalize(&url_b, &tenant_a, false, &["accept"], &[("Accept", accept_b)])
                .expect("k_vary");
            prop_assert_ne!(&k1, &k_vary);
        }

        // Credentialed or non-2xx responses are NEVER shared-cacheable.
        prop_assert!(!is_response_shared_cacheable(200, &[("X-API-Key", &frag_a)], &[], false, false));
        prop_assert!(!is_response_shared_cacheable(200, &[], &[], true, false));
        prop_assert!(!is_response_shared_cacheable(500, &[], &[], false, false));
    }
}
