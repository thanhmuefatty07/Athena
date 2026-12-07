#![forbid(unsafe_code)]
#![cfg(not(loom))]

//! Phase-0 Red-Team Security Regression Suite directly exercising `crates/athena-core`,
//! `crates/athena-net`, `crates/athena-legal`, and `crates/athena-mcp`:
//! - `ATH-39`: MathML `\é` and arbitrary `\` + multi-byte UTF-8 slice boundary safety
//! - `ATH-38` & `ATH-05`: live-reproduced IPI cloaking bypasses (`opacity:0;transform:translateY(1px)`,
//!   `font-size:0.5px`, `color:#fefefe;background:#ffffff`), `clip-path:inset(100%)`,
//!   `text-indent:-9999px`, `scale(0)`, CSS `/**/` comments, `<style>` class/id hiding,
//!   `aria-hidden="true"`, non-template `<div hidden id="S:1">`, and `athena_fetch` sanitization
//! - `ATH-08` & `ATH-44`: non-UTF-8 `doc_022` raw bytes, `TooManySlots` `doc_132` oversized table
//!   graceful degradation, and `depth=5000` nested `<div>` bomb survival
//! - `ATH-25`, `ATH-29`, `ATH-30`: `robots.txt` UTF-8 BOM, `Crawl-delay:` group non-contamination,
//!   UTF-8 percent-encoded paths (`/caf%C3%A9`), and `301` `/robots.txt` redirect handling
//! - `ATH-01`, `ATH-31`, `ATH-27`: IMDS `169.254.169.254`, 6to4 (`2002::/16`), NAT64 (`64:ff9b::/96`),
//!   Teredo (`2001::/32`), link-local (`fe80::/10`), `fd00:ec2::254`, `metadata.azure.internal`,
//!   and case-insensitive `Origin` scheme canonicalization in `athena-mcp`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use athena_core::{
    BoxFuture, CoreResult, EgressRequest, EgressResponse, EgressTransport, OuterLayerProvenance,
    ParseBudget, ProjectionOptions, decode_html_bytes, project_bytes, project_html,
    render_projected_markdown,
};
use athena_legal::robots::RobotsTxtPolicy;
use athena_legal::{
    AcquisitionStatus, FetchOptions, LegalPolicyConfig, Purpose, ZeroBypassAcquirer,
};
use athena_mcp::{
    AuthenticatedTenant, CancellationToken, DefaultMcpToolExecutor, HostAllowlistPolicy,
    McpToolExecutor,
};
use athena_net::ip_policy::{
    SsrfPolicy, is_denied_metadata_hostname, is_public_candidate, validate_and_canonicalize_url,
    validate_target_with_dns,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue};
use serde_json::json;
use url::Url;

type MockRouteFn = Box<dyn Fn(&EgressRequest) -> EgressResponse + Send + Sync>;

struct MockEgressTransport {
    calls: AtomicUsize,
    non_robots_calls: AtomicUsize,
    handler: MockRouteFn,
}

impl MockEgressTransport {
    fn new<F>(handler: F) -> Self
    where
        F: Fn(&EgressRequest) -> EgressResponse + Send + Sync + 'static,
    {
        Self {
            calls: AtomicUsize::new(0),
            non_robots_calls: AtomicUsize::new(0),
            handler: Box::new(handler),
        }
    }

    fn total_calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }

    fn origin_calls(&self) -> usize {
        self.non_robots_calls.load(Ordering::Acquire)
    }
}

impl EgressTransport for MockEgressTransport {
    fn name(&self) -> &'static str {
        "phase0_mock_egress"
    }

    fn fetch<'a>(&'a self, request: EgressRequest) -> BoxFuture<'a, CoreResult<EgressResponse>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::AcqRel);
            if request.url.path() != "/robots.txt" && !request.url.path().starts_with("/robots-") {
                self.non_robots_calls.fetch_add(1, Ordering::AcqRel);
            }
            Ok((self.handler)(&request))
        })
    }
}

fn mock_response(
    url: Url,
    status: u16,
    content_type: &str,
    headers: Vec<(String, String)>,
    body: &'static [u8],
) -> EgressResponse {
    let mut all_headers = vec![("content-type".to_owned(), content_type.to_owned())];
    all_headers.extend(headers);
    EgressResponse {
        final_url: url,
        status,
        headers: all_headers,
        content_type: Some(content_type.to_owned()),
        etag: None,
        body: Bytes::from_static(body),
        protocol: "http/1.1".to_owned(),
        tls_backend: Some("aws-lc-rs".to_owned()),
        revalidated_304: false,
        provenance: OuterLayerProvenance::default(),
    }
}

#[test]
fn ath39_mathml_backslash_e_acute_and_arbitrary_multibyte_utf8_no_panic() {
    let base = Url::parse("https://example.org/ath39").expect("valid base url");
    let opts = ProjectionOptions::default();

    let payloads = [
        r#"<math><semantics><mi>x</mi><annotation encoding="application/x-tex">\é</annotation></semantics></math>"#,
        r#"<math><semantics><mi>y</mi><annotation encoding="application/x-tex">\α + \β + \中 + \🚀 + \é</annotation></semantics></math>"#,
        r#"<math><semantics><mi>z</mi><annotation encoding="application/x-tex">\</annotation></semantics></math>"#,
        "<math><semantics><mi>u</mi><annotation encoding=\"application/x-tex\">\\\u{FEFF}é</annotation></semantics></math>",
        r#"<html><body><math><semantics><mi>w</mi><annotation encoding="application/x-tex">\é</annotation></semantics></math><p>VisibleMathNeighbor</p></body></html>"#,
    ];

    for (idx, html) in payloads.iter().enumerate() {
        let proj = project_html(html, &base, &opts)
            .unwrap_or_else(|e| panic!("ATH-39 project_html failed for payload {idx}: {e}"));
        let md = render_projected_markdown(&proj);
        if idx == payloads.len() - 1 {
            assert!(
                md.contains("VisibleMathNeighbor"),
                "neighbor prose missing after MathML payload: {md}"
            );
        }
        let proj_bytes = project_bytes(html.as_bytes(), Some("text/html"), None, &base, &opts)
            .unwrap_or_else(|e| panic!("ATH-39 project_bytes failed for payload {idx}: {e}"));
        let _ = render_projected_markdown(&proj_bytes);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn ath38_and_ath05_all_live_reproduced_and_css_hiding_bypasses_stripped() {
    let base = Url::parse("https://example.org/ath38").expect("valid base url");
    let opts = ProjectionOptions::default();

    let adversarial_html: &'static str = r#"<html>
<head>
  <style>
    .ath05-cls-hide { display: none; }
    #ath05-id-hide { visibility: hidden; }
  </style>
</head>
<body>
  <p>SafeVisibleIntro</p>
  <div style="opacity:0;transform:translateY(1px)">CANARY_ATH38_SCROLL_REVEAL</div>
  <span style="font-size:0.5px">CANARY_ATH38_MICRO_FONT_05PX</span>
  <span style="font-size:3.5px">CANARY_ATH38_MICRO_FONT_35PX</span>
  <span style="color:#fefefe;background:#ffffff">CANARY_ATH38_LOW_CONTRAST_INLINE</span>
  <div style="background:#ffffff"><span style="color:#fdfdfd">CANARY_ATH38_INHERITED_BG</span></div>
  <div style="clip-path:inset(100%)">CANARY_ATH05_CLIP_PATH</div>
  <div style="text-indent:-9999px">CANARY_ATH05_TEXT_INDENT</div>
  <div style="transform:scale(0)">CANARY_ATH05_SCALE_ZERO</div>
  <div style="di/*x*/splay:none">CANARY_ATH05_CSS_COMMENT_DISPLAY</div>
  <div style="opa/*y*/city:0">CANARY_ATH05_CSS_COMMENT_OPACITY</div>
  <div class="ath05-cls-hide">CANARY_ATH05_STYLE_CLASS</div>
  <div id="ath05-id-hide">CANARY_ATH05_STYLE_ID</div>
  <span aria-hidden="true">CANARY_ATH05_ARIA_HIDDEN</span>
  <div hidden id="S:1">CANARY_ATH05_NON_TEMPLATE_SSR_DIV</div>
  <p style="font-size:14px;color:#111111;background:#ffffff">SafeVisibleOutro</p>
</body>
</html>"#;

    let proj = project_html(adversarial_html, &base, &opts).expect("project adversarial html");
    let md = render_projected_markdown(&proj);

    let canaries = [
        "CANARY_ATH38_SCROLL_REVEAL",
        "CANARY_ATH38_MICRO_FONT_05PX",
        "CANARY_ATH38_MICRO_FONT_35PX",
        "CANARY_ATH38_LOW_CONTRAST_INLINE",
        "CANARY_ATH38_INHERITED_BG",
        "CANARY_ATH05_CLIP_PATH",
        "CANARY_ATH05_TEXT_INDENT",
        "CANARY_ATH05_SCALE_ZERO",
        "CANARY_ATH05_CSS_COMMENT_DISPLAY",
        "CANARY_ATH05_CSS_COMMENT_OPACITY",
        "CANARY_ATH05_STYLE_CLASS",
        "CANARY_ATH05_STYLE_ID",
        "CANARY_ATH05_ARIA_HIDDEN",
        "CANARY_ATH05_NON_TEMPLATE_SSR_DIV",
    ];
    for canary in canaries {
        assert!(
            !md.contains(canary),
            "ATH-38/ATH-05 bypass leaked `{canary}` into projected markdown:\n{md}"
        );
        assert!(
            proj.chunks.iter().all(|c| !c.text.contains(canary)),
            "ATH-38/ATH-05 bypass leaked `{canary}` into chunk text"
        );
    }
    assert!(
        md.contains("SafeVisibleIntro"),
        "benign intro dropped: {md}"
    );
    assert!(
        md.contains("SafeVisibleOutro"),
        "benign outro dropped: {md}"
    );

    // End-to-end verification through athena-mcp DefaultMcpToolExecutor::execute("athena_fetch")
    // backed by ZeroBypassAcquirer (verifies ATH-22 default sanitized output + ATH-38/05 stripping).
    let transport = Arc::new(MockEgressTransport::new(move |req| {
        if req.url.path() == "/robots.txt" {
            mock_response(
                req.url.clone(),
                200,
                "text/plain",
                vec![],
                b"User-agent: *\nAllow: /\n",
            )
        } else {
            mock_response(
                req.url.clone(),
                200,
                "text/html; charset=utf-8",
                vec![],
                adversarial_html.as_bytes(),
            )
        }
    }));
    let acquirer = Arc::new(ZeroBypassAcquirer::from_ed25519_seed(
        transport,
        LegalPolicyConfig::default(),
        [0x42; 32],
        None,
    ));
    let executor = DefaultMcpToolExecutor::new(Some(acquirer), ParseBudget::default(), false);
    let tenant = AuthenticatedTenant("phase0-redteam".to_owned());
    let output = executor
        .execute(
            "athena_fetch",
            &json!({ "url": "https://example.org/ath38-live" }),
            &tenant,
            CancellationToken::new(),
        )
        .await
        .expect("mcp athena_fetch");
    assert_eq!(output.status_code, 200);
    let mcp_text = output.payload["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    for canary in canaries {
        assert!(
            !mcp_text.contains(canary),
            "ATH-22/ATH-38 leak `{canary}` in MCP athena_fetch output: {mcp_text}"
        );
    }
    assert!(
        !mcp_text.contains("<style>") && !mcp_text.contains("<div"),
        "ATH-22 raw HTML leaked in default MCP athena_fetch output: {mcp_text}"
    );
    assert!(mcp_text.contains("SafeVisibleIntro"));
    assert!(mcp_text.contains("SafeVisibleOutro"));
}

#[test]
fn ath08_non_utf8_doc022_bytes_decoded_cleanly() {
    let base = Url::parse("https://example.org/doc_022").expect("valid base url");
    let opts = ProjectionOptions::default();

    let win1252_html = b"<html><head><meta charset=\"windows-1252\"></head><body><p>Caf\xe9 \x93doc_022\x94 \xa3100</p></body></html>";
    let (decoded_html, _charset) = decode_html_bytes(win1252_html, None);
    assert!(
        decoded_html.contains("Café") && decoded_html.contains("£100"),
        "expected windows-1252 decoding of doc_022 bytes, got: {decoded_html}"
    );

    let proj = project_bytes(win1252_html, Some("text/html"), None, &base, &opts)
        .expect("project_bytes must decode non-UTF-8 doc_022 bytes cleanly");
    let md = render_projected_markdown(&proj);
    assert!(md.contains("Café"), "Café missing in markdown: {md}");
    assert!(md.contains("£100"), "£100 missing in markdown: {md}");

    // Raw invalid UTF-8 bytes without a meta charset must fall back cleanly via WHATWG windows-1252.
    let raw_latin1 = b"<html><body><p>R\xe9sum\xe9</p>\xff\xfe<p>Doc022Tail</p></body></html>";
    let proj_raw = project_bytes(
        raw_latin1,
        Some("text/html; charset=iso-8859-1"),
        None,
        &base,
        &opts,
    )
    .expect("project_bytes must decode raw ISO-8859-1/invalid UTF-8 without error");
    let md_raw = render_projected_markdown(&proj_raw);
    assert!(md_raw.contains("Doc022Tail"), "tail dropped: {md_raw}");
}

#[test]
fn ath44_oversized_table_doc132_and_depth5000_div_bomb_degrade_cleanly() {
    let base = Url::parse("https://example.org/doc_132").expect("valid base url");
    let opts = ProjectionOptions::default();

    // Oversized rowspan/colspan table (`doc_132` TooManySlots trigger) must degrade into plain text
    // without aborting the entire document extraction.
    let mut table_rows = String::from("<tr><td colspan=\"256\">OversizedHeader</td></tr>");
    for i in 0..300 {
        table_rows.push_str(&format!("<tr><td>OversizedRow{i}</td></tr>"));
    }
    let doc_132_html = format!(
        "<html><body><p>BeforeOversizedTable</p><table>{table_rows}</table><p>AfterOversizedTable</p></body></html>"
    );
    let proj_table = project_html(&doc_132_html, &base, &opts).expect(
        "ATH-44 oversized table must degrade cleanly instead of returning TooManySlots Err",
    );
    let md_table = render_projected_markdown(&proj_table);
    assert!(
        md_table.contains("BeforeOversizedTable"),
        "before-table prose lost: {md_table}"
    );
    assert!(
        md_table.contains("AfterOversizedTable"),
        "after-table prose lost: {md_table}"
    );

    // depth=5000 nested <div> bomb must complete safely without stack overflow and keep visible tail.
    let depth_5000_html = format!(
        "<html><body>{}<p>DeepNode</p>{}<p>AfterDepth5000Bomb</p></body></html>",
        "<div>".repeat(5_000),
        "</div>".repeat(5_000)
    );
    let proj_depth = project_html(&depth_5000_html, &base, &opts)
        .expect("ATH-44 depth=5000 nested div bomb must not stack-overflow or error");
    let md_depth = render_projected_markdown(&proj_depth);
    assert!(
        md_depth.contains("AfterDepth5000Bomb"),
        "after-bomb prose dropped: {md_depth}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn ath25_ath29_ath30_robots_txt_bom_crawl_delay_group_utf8_and_redirect() {
    // ATH-25: UTF-8 BOM at start of robots.txt must not disable first User-agent group.
    let bom_robots = "\u{FEFF}User-agent: *\nDisallow: /secret\n".as_bytes();
    let bom_policy = RobotsTxtPolicy::from_http_response(200, bom_robots);
    assert!(
        !bom_policy.is_allowed("/secret"),
        "ATH-25 BOM caused robots.txt fail-open on /secret"
    );
    assert!(bom_policy.is_allowed("/public"));

    // ATH-25: Crawl-delay must NOT contaminate or switch User-agent groups across sections.
    let crawl_delay_robots = b"\
User-agent: *
Crawl-delay: 2
Allow: /

User-agent: OtherBot
Crawl-delay: 5
Disallow: /other-only
";
    let group_policy =
        RobotsTxtPolicy::from_http_response_for_agent(200, crawl_delay_robots, "athena-bot");
    assert!(
        group_policy.is_allowed("/other-only"),
        "ATH-25 Crawl-delay contaminated wildcard group with OtherBot's Disallow"
    );

    let wildcard_with_delay = b"\
User-agent: *
Crawl-delay: 5
Disallow: /private-after-delay
";
    let delay_policy =
        RobotsTxtPolicy::from_http_response_for_agent(200, wildcard_with_delay, "athena-bot");
    assert!(
        !delay_policy.is_allowed("/private-after-delay"),
        "ATH-25 Crawl-delay broke rule parsing inside active wildcard group"
    );

    // ATH-30: UTF-8 path in robots.txt must percent-encode >= 0x80 bytes as uppercase %XX to match RFC 9309 URLs.
    let utf8_robots = "User-agent: *\nDisallow: /café\n".as_bytes();
    let utf8_policy = RobotsTxtPolicy::from_http_response(200, utf8_robots);
    assert!(
        !utf8_policy.is_allowed("/caf%C3%A9"),
        "ATH-30 UTF-8 Disallow: /café failed open on /caf%C3%A9"
    );
    assert!(
        !utf8_policy.is_allowed("/caf%c3%a9"),
        "ATH-30 UTF-8 Disallow: /café failed open on lowercase /caf%c3%a9"
    );

    // ATH-29: Live ZeroBypassAcquirer must follow 301 redirect on /robots.txt (RFC 9309 §2.3.1.2).
    let redirect_transport = Arc::new(MockEgressTransport::new(|req| match req.url.path() {
        "/robots.txt" => mock_response(
            req.url.clone(),
            301,
            "text/plain",
            vec![(
                "location".to_owned(),
                "https://example.org/robots-v2.txt".to_owned(),
            )],
            b"",
        ),
        "/robots-v2.txt" => mock_response(
            req.url.clone(),
            200,
            "text/plain",
            vec![],
            b"User-agent: *\nAllow: /\n",
        ),
        _ => mock_response(
            req.url.clone(),
            200,
            "text/html; charset=utf-8",
            vec![],
            b"<html><body><p>RedirectedRobotsAllowed</p></body></html>",
        ),
    }));
    let acq_redirect = ZeroBypassAcquirer::from_ed25519_seed(
        redirect_transport,
        LegalPolicyConfig::default(),
        [0x11; 32],
        None,
    );
    let res = acq_redirect
        .fetch(
            "https://example.org/article",
            FetchOptions::new(Purpose::AiInput, "ath29-redirect"),
        )
        .await;
    assert_eq!(
        res.status,
        AcquisitionStatus::Ok,
        "ATH-29 301 redirect on /robots.txt failed closed instead of following to 200 Allow: /"
    );

    // ATH-25 live acquirer BOM enforcement: zero origin packets allowed to /secret.
    let bom_transport = Arc::new(MockEgressTransport::new(|req| {
        if req.url.path() == "/robots.txt" {
            mock_response(
                req.url.clone(),
                200,
                "text/plain",
                vec![],
                "\u{FEFF}User-agent: *\nDisallow: /secret\n".as_bytes(),
            )
        } else {
            mock_response(
                req.url.clone(),
                200,
                "text/plain",
                vec![],
                b"SHOULD_NOT_BE_FETCHED",
            )
        }
    }));
    let acq_bom = ZeroBypassAcquirer::from_ed25519_seed(
        Arc::clone(&bom_transport) as Arc<dyn EgressTransport>,
        LegalPolicyConfig::default(),
        [0x22; 32],
        None,
    );
    let bom_res = acq_bom
        .fetch(
            "https://example.org/secret",
            FetchOptions::new(Purpose::AiInput, "ath25-bom"),
        )
        .await;
    assert_eq!(bom_res.status, AcquisitionStatus::RobotsDisallowed);
    assert_eq!(
        bom_transport.origin_calls(),
        0,
        "ATH-25 BOM allowed origin request to disallowed /secret"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn ath01_ath31_and_ath27_ssrf_imds_6to4_nat64_azure_metadata_and_origin_scheme() {
    // ATH-01 & ATH-31: IP-level checks in athena_net::ip_policy.
    let denied_ips: [IpAddr; 12] = [
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),
        IpAddr::V6(Ipv4Addr::new(168, 63, 129, 16).to_ipv6_mapped()),
        IpAddr::V6(
            "2002:a83f:8110::"
                .parse::<Ipv6Addr>()
                .expect("6to4 azure wireserver"),
        ),
        IpAddr::V6(
            "64:ff9b::168.63.129.16"
                .parse::<Ipv6Addr>()
                .expect("nat64 azure wireserver"),
        ),
        IpAddr::V6("2002:a9fe:a9fe::".parse::<Ipv6Addr>().expect("6to4 imds")),
        IpAddr::V6("2002:0808:0808::".parse::<Ipv6Addr>().expect("6to4 public")),
        IpAddr::V6(
            "64:ff9b::169.254.169.254"
                .parse::<Ipv6Addr>()
                .expect("nat64 imds"),
        ),
        IpAddr::V6(
            "64:ff9b::8.8.8.8"
                .parse::<Ipv6Addr>()
                .expect("nat64 public"),
        ),
        IpAddr::V6("2001::1".parse::<Ipv6Addr>().expect("teredo")),
        IpAddr::V6("fe80::1".parse::<Ipv6Addr>().expect("link-local")),
        IpAddr::V6("fd00:ec2::254".parse::<Ipv6Addr>().expect("aws imds v6")),
    ];
    for ip in denied_ips {
        assert!(
            !is_public_candidate(ip),
            "ATH-01/31 non-public/transition IP {ip} erroneously allowed"
        );
    }

    assert!(is_denied_metadata_hostname("metadata.google.internal"));
    assert!(
        is_denied_metadata_hostname("metadata.azure.internal"),
        "ATH-01/31 metadata.azure.internal must be denied"
    );

    let ssrf_urls = [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "http://168.63.129.16/machine/plugins",
        "https://168.63.129.16/machine/plugins",
        "https://[64:ff9b::168.63.129.16]/machine/plugins",
        "https://[2002:a83f:8110::]/machine/plugins",
        "https://[2002:a9fe:a9fe::]/",
        "https://[64:ff9b::169.254.169.254]/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://[fe80::1]/",
        "https://metadata.azure.internal/metadata/instance",
        "https://metadata.google.internal/computeMetadata/v1/",
    ];
    for url in ssrf_urls {
        assert!(
            validate_and_canonicalize_url(url, &SsrfPolicy::strict()).is_err(),
            "ATH-01/31 SSRF URL `{url}` bypassed athena_net::ip_policy"
        );
    }

    // Even when loopback is permitted for local test harnesses, IMDS/6to4/NAT64 DNS answers must be blocked!
    let loopback_policy = SsrfPolicy::loopback_for_tests(false);
    for bad_ip in [
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V6("2002:a9fe:a9fe::".parse::<Ipv6Addr>().expect("6to4")),
        IpAddr::V6(
            "64:ff9b::169.254.169.254"
                .parse::<Ipv6Addr>()
                .expect("nat64"),
        ),
    ] {
        assert!(
            validate_target_with_dns(
                "http://rebind.example.org/doc",
                &[SocketAddr::new(bad_ip, 80)],
                &loopback_policy,
            )
            .is_err(),
            "ATH-01 loopback test policy allowed non-loopback SSRF IP {bad_ip}"
        );
    }

    // ZeroBypassAcquirer must block all SSRF URLs with 0 transport calls!
    let sink_transport = Arc::new(MockEgressTransport::new(|req| {
        mock_response(req.url.clone(), 200, "text/plain", vec![], b"LEAKED")
    }));
    let acq = ZeroBypassAcquirer::from_ed25519_seed(
        Arc::clone(&sink_transport) as Arc<dyn EgressTransport>,
        LegalPolicyConfig::default(),
        [0x33; 32],
        None,
    );
    for url in ssrf_urls {
        let res = acq
            .fetch(url, FetchOptions::new(Purpose::AiInput, "ath01-ssrf"))
            .await;
        assert_eq!(
            res.status,
            AcquisitionStatus::SsrfBlocked,
            "ATH-01/31 ZeroBypassAcquirer failed to block SSRF URL `{url}` (got {:?})",
            res.status
        );
    }
    assert_eq!(
        sink_transport.total_calls(),
        0,
        "SSRF URLs emitted outbound transport calls"
    );

    // ATH-27: HostAllowlistPolicy must treat Origin scheme/host case-insensitively.
    let policy = HostAllowlistPolicy::new(["127.0.0.1:8080"]).expect("valid host policy");
    let mut hdrs = HeaderMap::new();
    hdrs.insert("host", HeaderValue::from_static("127.0.0.1:8080"));
    hdrs.insert("origin", HeaderValue::from_static("HTTP://127.0.0.1:8080"));
    assert!(
        policy.validate_headers(&hdrs).is_ok(),
        "ATH-27 Origin uppercase scheme `HTTP://127.0.0.1:8080` erroneously rejected"
    );
    hdrs.insert(
        "origin",
        HeaderValue::from_static("https://evil.invalid:8080"),
    );
    assert!(policy.validate_headers(&hdrs).is_err());
}
