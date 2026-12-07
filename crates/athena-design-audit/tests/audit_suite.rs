use ahash::AHashSet;
use athena_design_audit::{
    ALL_RULES, AuditOptions, SARIF_SCHEMA_URI, SARIF_VERSION, audit_html, audit_html_with_options,
    find_rule_meta,
};
use serde_json::Value;

fn has_rule(html: &str, rule_id: &str) -> bool {
    let report = audit_html(html).expect("audit_html should succeed");
    report.diagnostics.iter().any(|d| d.rule_id == rule_id)
}

fn wrap_doc(head_extra: &str, body: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Test</title>
  {head_extra}
</head>
<body>
  {body}
</body>
</html>"#
    )
}

#[test]
fn registry_has_at_least_25_unique_rules() {
    assert!(
        ALL_RULES.len() >= 25,
        "expected >= 25 rules, got {}",
        ALL_RULES.len()
    );
    let mut ids = AHashSet::new();
    let mut slugs = AHashSet::new();
    for r in ALL_RULES {
        assert!(ids.insert(r.id), "duplicate rule id {}", r.id);
        assert!(slugs.insert(r.slug), "duplicate rule slug {}", r.slug);
        assert!(find_rule_meta(r.id).is_some());
    }
}

#[test]
fn all_34_rules_trigger_on_targeted_fixtures() {
    // 1. DA-TYPO-001 skipped-heading-level
    assert!(has_rule(
        &wrap_doc("", "<h1>Title</h1><h3>Skipped</h3>"),
        "DA-TYPO-001"
    ));
    // 2. DA-TYPO-002 multiple-h1
    assert!(has_rule(
        &wrap_doc("", "<h1>One</h1><h1>Two</h1>"),
        "DA-TYPO-002"
    ));
    // 3. DA-TYPO-003 tiny-body-text
    assert!(has_rule(
        &wrap_doc("<style>p { font-size: 11px; }</style>", "<p>Tiny</p>"),
        "DA-TYPO-003"
    ));
    // 4. DA-TYPO-004 excessive-line-length
    assert!(has_rule(
        &wrap_doc(
            "<style>.prose { max-width: 110ch; }</style>",
            "<p class=\"prose\">Text</p>"
        ),
        "DA-TYPO-004"
    ));
    // 5. DA-TYPO-005 flat-type-hierarchy
    assert!(has_rule(
        &wrap_doc(
            "<style>body { font-size: 16px; } h1 { font-size: 18px; }</style>",
            "<h1>Small Heading</h1><p>Body</p>"
        ),
        "DA-TYPO-005"
    ));
    // 6. DA-TYPO-006 overused-ai-font
    assert!(has_rule(
        &wrap_doc(
            "<style>body { font-family: 'Inter', sans-serif; }</style>",
            "<p>Hi</p>"
        ),
        "DA-TYPO-006"
    ));
    // 7. DA-TYPO-007 tight-line-height
    assert!(has_rule(
        &wrap_doc("<style>p { line-height: 1.05; }</style>", "<p>Tight</p>"),
        "DA-TYPO-007"
    ));
    // 8. DA-CONT-001 wcag-aa-text-contrast
    assert!(has_rule(
        &wrap_doc(
            "",
            r##"<p style="color:#9ca3af;background:#ffffff">Muted</p>"##
        ),
        "DA-CONT-001"
    ));
    // 9. DA-CONT-002 apca-perceptual-contrast
    assert!(has_rule(
        &wrap_doc(
            "",
            r##"<p style="color:#cbd5e1;background:#ffffff">Faint</p>"##
        ),
        "DA-CONT-002"
    ));
    // 10. DA-CONT-003 gray-on-colored-surface
    assert!(has_rule(
        &wrap_doc(
            "",
            r##"<p style="color:#808080;background:#1d4ed8">Gray on blue</p>"##
        ),
        "DA-CONT-003"
    ));
    // 11. DA-A11Y-001 clickable-non-semantic
    assert!(has_rule(
        &wrap_doc("", r#"<div onclick="go()">Click me</div>"#),
        "DA-A11Y-001"
    ));
    // 12. DA-A11Y-002 focus-outline-suppressed
    assert!(has_rule(
        &wrap_doc(
            "<style>button:focus { outline: none; }</style>",
            "<button>Go</button>"
        ),
        "DA-A11Y-002"
    ));
    // 13. DA-A11Y-003 missing-focus-visible
    assert!(has_rule(
        &wrap_doc(
            "<style>.btn { background: #111827; color: #ffffff; border: 1px solid #111827; }</style>",
            "<button class=\"btn\">Go</button>"
        ),
        "DA-A11Y-003"
    ));
    // 14. DA-A11Y-004 small-touch-target
    assert!(has_rule(
        &wrap_doc("", r#"<button style="width:20px;height:20px">x</button>"#),
        "DA-A11Y-004"
    ));
    // 15. DA-A11Y-005 missing-img-alt
    assert!(has_rule(
        &wrap_doc("", r#"<img src="/a.png">"#),
        "DA-A11Y-005"
    ));
    // 16. DA-A11Y-006 missing-form-label
    assert!(has_rule(
        &wrap_doc("", r#"<input type="search" placeholder="Search">"#),
        "DA-A11Y-006"
    ));
    // 17. DA-A11Y-007 missing-doc-lang-or-viewport
    assert!(has_rule(
        "<html><head></head><body><p>No lang</p></body></html>",
        "DA-A11Y-007"
    ));
    // 18. DA-LAY-001 nested-cards
    assert!(has_rule(
        &wrap_doc(
            "",
            r#"<div class="card"><div class="card">Inner</div></div>"#
        ),
        "DA-LAY-001"
    ));
    // 19. DA-LAY-002 spacing-rhythm-off-grid
    assert!(has_rule(
        &wrap_doc(
            "<style>.a{padding:13px}.b{margin:17px}.c{padding:7px}.d{gap:11px}</style>",
            "<div class=\"a b c d\">x</div>"
        ),
        "DA-LAY-002"
    ));
    // 20. DA-LAY-003 monotonous-spacing
    assert!(has_rule(
        &wrap_doc(
            "<style>.a{padding:16px}.b{margin:16px}.c{gap:16px}.d{padding:16px}</style>",
            "<div class=\"a b c d\">x</div>"
        ),
        "DA-LAY-003"
    ));
    // 21. DA-LAY-004 viewport-375-overflow-trap
    assert!(has_rule(
        &wrap_doc("", r#"<div style="min-width:640px">Wide</div>"#),
        "DA-LAY-004"
    ));
    // 22. DA-LAY-005 cramped-container-padding
    assert!(has_rule(
        &wrap_doc(
            "",
            r##"<div style="border:1px solid #111;padding:2px">Cramped</div>"##
        ),
        "DA-LAY-005"
    ));
    // 23. DA-LAY-006 centered-wall-of-text
    let wall = "This is a deliberately long multi-sentence paragraph of prose that stretches well beyond one hundred and eighty characters to demonstrate why center alignment breaks left-edge eye tracking for readers scanning dense explanatory documentation.";
    assert!(has_rule(
        &wrap_doc("", &format!(r#"<p style="text-align:center">{wall}</p>"#)),
        "DA-LAY-006"
    ));
    // 24. DA-PERF-001 transition-all-footgun
    assert!(has_rule(
        &wrap_doc(
            "<style>.btn { transition: all 200ms ease; }</style>",
            "<button class=\"btn\">Go</button>"
        ),
        "DA-PERF-001"
    ));
    // 25. DA-PERF-002 missing-reduced-motion
    assert!(has_rule(
        &wrap_doc(
            "<style>@keyframes fade { from { opacity: 0; } to { opacity: 1; } }</style>",
            "<p>Anim</p>"
        ),
        "DA-PERF-002"
    ));
    // 26. DA-SLOP-001 ai-purple-indigo-gradient
    assert!(has_rule(
        &wrap_doc(
            "",
            r##"<header style="background:linear-gradient(135deg,#6366f1,#a855f7)">Hero</header>"##
        ),
        "DA-SLOP-001"
    ));
    // 27. DA-SLOP-002 gratuitous-neon-glow
    assert!(has_rule(
        &wrap_doc(
            "",
            r#"<div style="box-shadow:0 0 24px rgba(168,85,247,0.8)">Glow</div>"#
        ),
        "DA-SLOP-002"
    ));
    // 28. DA-SLOP-003 gradient-text-clip
    assert!(has_rule(
        &wrap_doc(
            "<style>.gt { background: linear-gradient(90deg,#111,#555); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }</style>",
            "<h1 class=\"gt\">Grad</h1>"
        ),
        "DA-SLOP-003"
    ));
    // 29. DA-SLOP-004 raw-emoji-in-chrome
    assert!(has_rule(
        &wrap_doc("", "<h1>🚀 Launch Faster</h1>"),
        "DA-SLOP-004"
    ));
    // 30. DA-SLOP-005 ai-marketing-buzzword
    assert!(has_rule(
        &wrap_doc("", "<h1>Revolutionize your workflow with Next-Gen AI</h1>"),
        "DA-SLOP-005"
    ));
    // 31. DA-SLOP-006 decorative-bounce-animation
    assert!(has_rule(
        &wrap_doc("", r#"<span class="animate-bounce">New</span>"#),
        "DA-SLOP-006"
    ));
    // 32. DA-SLOP-007 homogeneous-3col-card-grid
    let grid3 = r#"<section style="display:grid;grid-template-columns:repeat(3,1fr)">
        <article class="card"><h2>A</h2><p>S1</p><p>F1</p></article>
        <article class="card"><h2>B</h2><p>S2</p><p>F2</p></article>
        <article class="card"><h2>C</h2><p>S3</p><p>F3</p></article>
    </section>"#;
    assert!(has_rule(&wrap_doc("", grid3), "DA-SLOP-007"));
    // 33. DA-SLOP-008 badge-overload
    let badges = "<span class=\"badge\">1</span><span class=\"badge\">2</span><span class=\"badge\">3</span><span class=\"badge\">4</span><span class=\"badge\">5</span><span class=\"badge\">6</span>";
    assert!(has_rule(&wrap_doc("", badges), "DA-SLOP-008"));
    // 34. DA-SLOP-009 side-tab-accent-border
    assert!(has_rule(
        &wrap_doc(
            "",
            r##"<div style="border-radius:12px;border-left:4px solid #6366f1">Tab</div>"##
        ),
        "DA-SLOP-009"
    ));
}

#[test]
fn sarif_210_structural_validation() {
    let html = wrap_doc(
        "<style>body { font-family: 'Inter', sans-serif; } button:focus { outline: none; }</style>",
        r##"<h1>🚀 Elevate Your Stack</h1><p style="color:#cbd5e1;background:#ffffff">Faint</p><button>Go</button>"##,
    );
    let report = audit_html_with_options(
        &html,
        &AuditOptions {
            artifact_uri: "fixtures/slop.html".to_owned(),
            ..AuditOptions::default()
        },
    )
    .expect("audit should succeed");

    let json_str = report.to_sarif_json().expect("SARIF JSON should serialize");
    let v: Value = serde_json::from_str(&json_str).expect("valid JSON");

    assert_eq!(v["$schema"].as_str(), Some(SARIF_SCHEMA_URI));
    assert_eq!(v["version"].as_str(), Some(SARIF_VERSION));

    let runs = v["runs"].as_array().expect("runs array");
    assert_eq!(runs.len(), 1);
    let run = &runs[0];
    assert_eq!(
        run["tool"]["driver"]["name"].as_str(),
        Some("athena-design-audit")
    );
    assert_eq!(
        run["tool"]["driver"]["semanticVersion"].as_str(),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        run["invocations"][0]["executionSuccessful"].as_bool(),
        Some(true)
    );

    let rules = run["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules array");
    let results = run["results"].as_array().expect("results array");
    assert!(!rules.is_empty());
    assert!(!results.is_empty());

    for res in results {
        let rid = res["ruleId"].as_str().expect("ruleId");
        let ridx = res["ruleIndex"].as_u64().expect("ruleIndex") as usize;
        assert_eq!(rules[ridx]["id"].as_str(), Some(rid));
        let level = res["level"].as_str().expect("level");
        assert!(matches!(level, "note" | "warning" | "error"));
        assert!(!res["message"]["text"].as_str().unwrap_or("").is_empty());
        assert_eq!(
            res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].as_str(),
            Some("fixtures/slop.html")
        );
    }
}

#[test]
fn adversarial_slop_benchmark_5_of_5_recall_and_zero_false_positives() {
    let slop_1_classic_5defects = r##"<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body { font-family: 'Inter', sans-serif; background: #ffffff; color: #111827; margin: 0; }
  button:focus, a:focus, input:focus { outline: none; }
  .hero { background: linear-gradient(135deg, #6366f1 0%, #8b5cf6 50%, #3b82f6 100%); color: #ffffff; padding: 48px 32px; text-align: center; }
  .hero p { color: #e0e7ff; }
  .cards { display: grid; grid-template-columns: repeat(3, 1fr); gap: 24px; }
  .card { background: #ffffff; border: 1px solid #e5e7eb; border-radius: 12px; padding: 24px; }
  .subtitle { color: #9ca3af; font-size: 14px; }
  .footnote { color: #cbd5e1; font-size: 13px; }
</style></head><body>
  <header class="hero"><h1>NovaPulse Workspace</h1><p>Monitor live throughput across regions.</p><button type="button">Create Report</button></header>
  <main><section class="cards">
    <article class="card"><h2>Active Requests</h2><p class="subtitle">Rolling volume</p><p class="footnote">2m ago</p></article>
    <article class="card"><h2>Median Latency</h2><p class="subtitle">Edge response</p><p class="footnote">2m ago</p></article>
    <article class="card"><h2>Error Budget</h2><p class="subtitle">Availability</p><p class="footnote">2m ago</p></article>
  </section><input type="search" placeholder="Filter..."></main>
</body></html>"##;

    let slop_2_dark_neon_saas = wrap_doc(
        r#"<style>
          body { background: #09090b; color: #f4f4f5; font-family: 'Space Grotesk', sans-serif; }
          .grad-title { background: linear-gradient(90deg, #a855f7, #ec4899); -webkit-background-clip: text; -webkit-text-fill-color: transparent; font-size: 40px; }
          .glow-card { box-shadow: 0 0 28px rgba(168, 85, 247, 0.75); padding: 24px; border-radius: 12px; }
          .cta { transition: all 300ms cubic-bezier(0.34, 1.56, 0.64, 1); background: #6366f1; color: #ffffff; padding: 12px 24px; }
        </style>"#,
        r#"<header><h1 class="grad-title">🚀 Revolutionize your workflow with Next-Gen AI</h1><button class="cta animate-bounce">✨ Get Started</button></header><div class="glow-card"><p>Fast.</p></div>"#,
    );

    let slop_3_nested_card_dashboard = wrap_doc(
        r#"<style>
          .card { border: 1px solid #d4d4d8; border-radius: 12px; padding: 16px; border-left: 4px solid #6366f1; }
          .mini-btn { width: 20px; height: 20px; transition: all 0.2s ease; }
        </style>"#,
        r#"<div class="card"><div class="card"><div onclick="openPanel()">Inspect</div><button class="mini-btn">×</button>
          <span class="badge">AI</span><span class="badge">New</span><span class="badge">Pro</span>
          <span class="badge">Beta</span><span class="badge">Fast</span><span class="badge">Live</span>
        </div></div>"#,
    );

    let slop_4_typo_mobile_trainwreck = wrap_doc(
        r#"<style>
          body { font-size: 11px; line-height: 1.05; }
          .wide { min-width: 720px; padding: 13px; margin: 17px; }
          .prose { max-width: 110ch; text-align: center; padding: 11px; }
        </style>"#,
        r#"<h1>First</h1><h1>Second</h1><h4>Skipped</h4>
        <div class="wide"><p class="prose">This centered wall of text exceeds one hundred and eighty characters easily and has no responsive constraint so on narrow mobile viewports it causes severe readability and horizontal overflow regressions for users.</p></div>
        <img src="/chart.png"><input type="text" placeholder="Email">"#,
    );

    let slop_5_flat_gray_motion = wrap_doc(
        r#"<style>
          body { font-size: 16px; background: #1d4ed8; color: #808080; }
          h1 { font-size: 18px; }
          .box { padding: 16px; margin: 16px; }
          .box2 { padding: 16px; gap: 16px; }
          .btn { background: #2563eb; color: #9ca3af; border: none; padding: 12px 20px; }
          @keyframes pulseDot { 0% { opacity: 0.4; } 100% { opacity: 1.0; } }
        </style>"#,
        r#"<h1>Flat Heading</h1><div class="box"><p>Gray on blue</p></div><div class="box2"><button class="btn">Save</button></div>"#,
    );

    let slop_fixtures = [
        ("slop_1_classic_5defects", slop_1_classic_5defects),
        ("slop_2_dark_neon_saas", slop_2_dark_neon_saas.as_str()),
        (
            "slop_3_nested_card_dashboard",
            slop_3_nested_card_dashboard.as_str(),
        ),
        (
            "slop_4_typo_mobile_trainwreck",
            slop_4_typo_mobile_trainwreck.as_str(),
        ),
        ("slop_5_flat_gray_motion", slop_5_flat_gray_motion.as_str()),
    ];

    let mut slop_detected = 0usize;
    for (name, html) in slop_fixtures {
        let rep = audit_html(html).expect("slop fixture parse");
        assert!(
            !rep.diagnostics.is_empty() && rep.scorecard.composite < 95,
            "expected slop fixture {name} to trigger diagnostics, got score {}",
            rep.scorecard.composite
        );
        slop_detected += 1;
    }
    assert_eq!(slop_detected, 5, "expected 5/5 recall across slop fixtures");

    // Clean Architectural Fixture 1: Firecrawl-style minimalist technical documentation & API landing
    let clean_firecrawl_arch = r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Firecrawl Architecture — Minimalist Docs</title>
  <style>
    :root {
      --bg: #f9f9f9;
      --surface: #ffffff;
      --ink: #111827;
      --muted: #4b5563;
      --accent: #c2410c;
      --border: #e5e7eb;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: "IBM Plex Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      font-size: 16px;
      line-height: 1.6;
      background-color: var(--bg);
      color: var(--ink);
    }
    a:focus-visible, button:focus-visible, input:focus-visible {
      outline: 2px solid #111827;
      outline-offset: 2px;
    }
    header {
      background-color: var(--surface);
      border-bottom: 1px solid var(--border);
      padding: 16px 24px;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    main {
      max-width: 1080px;
      margin: 0 auto;
      padding: 48px 24px;
    }
    h1 { font-size: 36px; line-height: 1.2; margin: 0 0 16px 0; }
    h2 { font-size: 24px; line-height: 1.3; margin: 32px 0 12px 0; }
    h3 { font-size: 18px; line-height: 1.4; margin: 0 0 8px 0; }
    p { max-width: 68ch; margin: 0 0 16px 0; color: var(--muted); }
    .bento {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 24px;
      margin-top: 32px;
    }
    .panel {
      background-color: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 24px;
    }
    .btn-primary {
      background-color: var(--accent);
      color: #ffffff;
      border: 1px solid var(--accent);
      border-radius: 6px;
      min-width: 44px;
      min-height: 44px;
      padding: 12px 20px;
      font-size: 15px;
      font-weight: 600;
      transition: background-color 150ms ease, border-color 150ms ease;
    }
    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        transition-duration: 0.01ms !important;
      }
    }
  </style>
</head>
<body>
  <header>
    <a href="#top">Athena Engine</a>
    <nav><a href="#endpoints">Endpoints</a></nav>
  </header>
  <main id="top">
    <h1>Deterministic Web Extraction</h1>
    <p>Parse arbitrary HTML documents into grounded Markdown and canonical TOON tables with bounded memory.</p>
    <form>
      <label for="api-url">Target URL</label>
      <input id="api-url" type="url" placeholder="https://example.com">
      <button class="btn-primary" type="submit">Run Scrape</button>
    </form>
    <h2 id="endpoints">Pipeline Stages</h2>
    <section class="bento">
      <article class="panel">
        <h3>Slab DOM Parser</h3>
        <p>Zero-copy packed node slab bounded to 36 bytes per node.</p>
      </article>
      <article class="panel">
        <h3>Grounded Tables</h3>
        <ul><li>Header interning</li><li>Rowspan expansion</li></ul>
      </article>
    </section>
  </main>
</body>
</html>"##;

    // Clean Architectural Fixture 2: Minimalist Dark Swiss-Grid Console
    let clean_swiss_dark = r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Telemetry Grid</title>
  <style>
    body {
      margin: 0;
      background-color: #0a0a0a;
      color: #f4f4f5;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      font-size: 16px;
      line-height: 1.5;
    }
    main { max-width: 960px; margin: 0 auto; padding: 32px 24px; }
    h1 { font-size: 32px; margin: 0 0 12px 0; }
    h2 { font-size: 22px; margin: 24px 0 8px 0; }
    p { max-width: 65ch; color: #d4d4d8; }
    .btn {
      background-color: #fafafa;
      color: #09090b;
      border: 1px solid #e4e4e7;
      border-radius: 6px;
      min-width: 44px;
      min-height: 44px;
      padding: 10px 16px;
      font-size: 14px;
    }
    .btn:focus-visible { outline: 2px solid #fafafa; outline-offset: 2px; }
  </style>
</head>
<body>
  <main>
    <h1>Cluster Status</h1>
    <p>All worker nodes report healthy steady-state tail latency.</p>
    <h2>Region Summary</h2>
    <button class="btn" type="button">Acknowledge</button>
  </main>
</body>
</html>"##;

    for (name, clean_html) in [
        ("clean_firecrawl_arch", clean_firecrawl_arch),
        ("clean_swiss_dark", clean_swiss_dark),
    ] {
        let rep = audit_html(clean_html).expect("clean fixture parse");
        assert!(
            rep.diagnostics.is_empty(),
            "expected 0 false positives on {name}, got {}: {:?}",
            rep.diagnostics.len(),
            rep.diagnostics
        );
        assert!(
            rep.scorecard.composite >= 95,
            "expected score >= 95 on {name}, got {}",
            rep.scorecard.composite
        );
    }
}

#[test]
fn depth_5000_adversarial_div_bomb_survives_without_overflow() {
    let mut bomb = String::with_capacity(5000 * 11 + 64);
    for _ in 0..5000 {
        bomb.push_str("<div>");
    }
    bomb.push_str("<span>payload</span>");
    for _ in 0..5000 {
        bomb.push_str("</div>");
    }

    // Default MAX_DOM_DEPTH = 512
    let rep_bounded = audit_html(&bomb).expect("depth=5000 bounded audit");
    assert!(rep_bounded.summary.total_nodes >= 5_002);
    assert!(rep_bounded.summary.clipped_nodes > 0);

    // Full depth iterative traversal (`max_depth = 10_000`) with zero recursion
    let rep_full = audit_html_with_options(
        &bomb,
        &AuditOptions {
            max_depth: 10_000,
            ..AuditOptions::default()
        },
    )
    .expect("depth=5000 full iterative audit");
    assert_eq!(rep_full.summary.clipped_nodes, 0);
}

#[test]
fn depth_5000_survives_on_256kib_thread_stack() {
    let mut bomb = String::with_capacity(5000 * 11 + 64);
    for _ in 0..5000 {
        bomb.push_str("<div>");
    }
    bomb.push_str("<span>leaf</span>");
    for _ in 0..5000 {
        bomb.push_str("</div>");
    }
    let handle = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || {
            let rep = audit_html_with_options(
                &bomb,
                &AuditOptions {
                    max_depth: 10_000,
                    ..AuditOptions::default()
                },
            )
            .expect("depth=5000 on 256 KiB stack");
            assert_eq!(rep.summary.clipped_nodes, 0);
            assert!(rep.summary.total_nodes >= 5_002);
        })
        .expect("spawn thread");
    handle.join().expect("thread should not overflow stack");
}
