#![forbid(unsafe_code)]

use athena_gateway::a2ui::{A2uiSurfaceRequest, handle_a2ui_surface, validate_a2ui_messages};
use athena_gateway::crawl_jobs::{AsyncCrawlParams, CrawlJobManager, CrawlJobStoreConfig};
use athena_gateway::qa_loop::{QaRunMode, QaRunRequest, execute_qa_run_with_ledger};
use athena_gateway::{FixturePageFetcher, GatewayEngine, GatewayHttpConfig, GatewayHttpHandle};
use athena_mcp::{AuthConfig, CancellationToken, HostAllowlistPolicy, TimeoutPolicy};
use athena_net::ip_policy::SsrfPolicy;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn start_test_gw() -> (GatewayHttpHandle, Arc<GatewayEngine>) {
    let fetcher = Arc::new(FixturePageFetcher::new());
    let engine = Arc::new(
        GatewayEngine::new(fetcher).with_ssrf_policy(SsrfPolicy::loopback_for_tests(false)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let host_policy = HostAllowlistPolicy::new([addr.to_string()]).expect("host policy");
    let auth = AuthConfig::new(b"wave5c-hmac-secret-at-least-32-bytes!", 300).expect("auth");
    let cfg = GatewayHttpConfig::new(
        addr.to_string(),
        host_policy,
        auth,
        TimeoutPolicy::default(),
    )
    .expect("cfg");
    let handle = GatewayHttpHandle::start_with_listener(listener, cfg, Arc::clone(&engine))
        .expect("start gateway");
    (handle, engine)
}

#[test]
fn wave5c_gw_a2ui_001_rejects_nested_bindings_obfuscated_schemes_legacy_keys_and_cross_surface_dm()
{
    // 1. Nested binding `action.url` -> dataModelUpdate prose key containing `java\tscript:alert(1)`
    let nested_bound = vec![
        json!({
            "dataModelUpdate": {
                "surfaceId": "s1",
                "contents": [
                    { "key": "note", "valueString": "java\tscript:alert(1)" }
                ]
            }
        }),
        json!({
            "surfaceUpdate": {
                "surfaceId": "s1",
                "components": [
                    {
                        "id": "btn",
                        "component": {
                            "Button": {
                                "action": { "name": "go", "url": { "path": "/note" } }
                            }
                        }
                    }
                ]
            }
        }),
    ];
    assert!(
        validate_a2ui_messages(&nested_bound).is_err(),
        "nested action.url binding resolving to obfuscated javascript: must be rejected"
    );

    // 2. HTML entity obfuscated scheme on literal URL
    let entity_scheme = vec![json!({
        "surfaceUpdate": {
            "surfaceId": "s1",
            "components": [
                {
                    "id": "lnk",
                    "component": {
                        "Button": {
                            "url": "java&#x09;script:alert(1)"
                        }
                    }
                }
            ]
        }
    })];
    assert!(
        validate_a2ui_messages(&entity_scheme).is_err(),
        "HTML-entity obfuscated javascript: URL must be rejected"
    );

    // 3. Disallowed scheme (file://) on url key
    let file_scheme = vec![json!({
        "surfaceUpdate": {
            "surfaceId": "s1",
            "components": [
                {
                    "id": "lnk",
                    "component": {
                        "Button": { "href": "file:///etc/passwd" }
                    }
                }
            ]
        }
    })];
    assert!(
        validate_a2ui_messages(&file_scheme).is_err(),
        "file:// scheme on Button.href must be rejected"
    );

    // 4. Legacy prototype-pollution accessor keys
    let legacy_key = vec![json!({
        "dataModelUpdate": {
            "surfaceId": "s1",
            "contents": [
                { "key": "__defineGetter__", "valueString": "x" }
            ]
        }
    })];
    assert!(
        validate_a2ui_messages(&legacy_key).is_err(),
        "__defineGetter__ dataModelUpdate key must be rejected"
    );
    let legacy_obj_key = vec![json!({
        "surfaceUpdate": {
            "surfaceId": "s1",
            "components": [
                {
                    "id": "t",
                    "component": { "Text": { "__lookupSetter__": "x" } }
                }
            ]
        }
    })];
    assert!(
        validate_a2ui_messages(&legacy_obj_key).is_err(),
        "__lookupSetter__ prop key must be rejected"
    );

    // 5. Explicit nesting depth cap (> 32)
    let mut deep = json!("leaf");
    for _ in 0..40 {
        deep = json!({ "nested": deep });
    }
    let deep_msg = vec![json!({
        "surfaceUpdate": {
            "surfaceId": "s1",
            "components": [
                { "id": "t", "component": { "Text": { "meta": deep } } }
            ]
        }
    })];
    assert!(
        validate_a2ui_messages(&deep_msg).is_err(),
        "A2UI nesting deeper than cap must be rejected"
    );

    // 6. Cross-surface isolation: dataModelUpdate on `s1` must NOT resolve into `s2`
    let isolated_safe = vec![
        json!({
            "dataModelUpdate": {
                "surfaceId": "s1",
                "contents": [
                    { "key": "img", "valueString": "not-a-valid-image-scheme://x" }
                ]
            }
        }),
        json!({
            "surfaceUpdate": {
                "surfaceId": "s2",
                "components": [
                    {
                        "id": "im",
                        "component": { "Image": { "url": { "path": "/img" } } }
                    }
                ]
            }
        }),
    ];
    assert!(
        validate_a2ui_messages(&isolated_safe).is_ok(),
        "s1 dataModelUpdate must not bleed into s2 surface lookup"
    );
}

#[tokio::test]
async fn wave5c_gw_a2ui_001_handler_validates_surface_id_and_matching_messages() {
    let (handle, _engine) = start_test_gw().await;
    let state = Arc::clone(&handle.state);
    let tenant = athena_mcp::AuthenticatedTenant("t-a2ui".to_owned());

    let bad_req = A2uiSurfaceRequest {
        surface_id: Some("bad id/<script>".to_owned()),
        messages: Some(vec![json!({
            "surfaceUpdate": {
                "surfaceId": "s1",
                "components": [{ "id": "t", "component": { "Text": { "text": "ok" } } }]
            }
        })]),
        ..Default::default()
    };
    assert!(
        handle_a2ui_surface(
            axum::extract::State(Arc::clone(&state)),
            axum::extract::Extension(tenant.clone()),
            axum::Json(bad_req),
        )
        .await
        .is_err(),
        "invalid surface_id must be rejected even when messages are supplied"
    );

    let mismatch_req = A2uiSurfaceRequest {
        surface_id: Some("expected-surface".to_owned()),
        messages: Some(vec![json!({
            "surfaceUpdate": {
                "surfaceId": "other-surface",
                "components": [{ "id": "t", "component": { "Text": { "text": "ok" } } }]
            }
        })]),
        ..Default::default()
    };
    assert!(
        handle_a2ui_surface(
            axum::extract::State(state),
            axum::extract::Extension(tenant),
            axum::Json(mismatch_req),
        )
        .await
        .is_err(),
        "mismatched message surfaceId vs request surfaceId must be rejected"
    );
    handle.shutdown().await;
}

#[tokio::test]
async fn wave5c_gw_crawl_001_per_tenant_quota_prevents_cross_tenant_starvation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let body = "<html><body><h1>ok</h1></body></html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let cfg = CrawlJobStoreConfig {
        max_jobs: 4,
        ttl: Duration::from_secs(60),
        webhook_ssrf_policy: SsrfPolicy::loopback_for_tests(false),
        ..CrawlJobStoreConfig::default()
    };
    let cancel = CancellationToken::new();
    let mgr = Arc::new(CrawlJobManager::new(cfg, cancel.clone()).expect("mgr"));
    let engine = Arc::new(
        GatewayEngine::new(Arc::new(FixturePageFetcher::new()))
            .with_ssrf_policy(SsrfPolicy::loopback_for_tests(false)),
    );

    let make_params = || AsyncCrawlParams {
        root_url: url::Url::parse(&format!("http://{addr}/")).expect("url"),
        limit: 1,
        max_depth: 0,
        concurrency: 1,
        formats: vec!["markdown".to_owned()],
        only_main_content: true,
        include_paths: vec![],
        exclude_paths: vec![],
        webhook: None,
    };

    let mut a_accepted = 0usize;
    let mut a_rejected = false;
    for _ in 0..4 {
        match mgr
            .enqueue_job(Arc::clone(&engine), "tenant-a".to_owned(), make_params())
            .await
        {
            Ok(_) => a_accepted += 1,
            Err(_) => {
                a_rejected = true;
                break;
            }
        }
    }
    assert!(
        a_rejected && a_accepted < 4,
        "tenant A must be capped below global max_jobs=4 (accepted={a_accepted}, rejected={a_rejected})"
    );

    assert!(
        mgr.enqueue_job(Arc::clone(&engine), "tenant-b".to_owned(), make_params())
            .await
            .is_ok(),
        "tenant B must not be starved by tenant A"
    );

    cancel.cancel();
    mgr.drain_on_shutdown(Duration::from_secs(2)).await;
    server.abort();
}

#[tokio::test]
async fn wave5c_gw_qa_001_browser_mode_passes_ephemeral_ssrf_proxy() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let driver = tmp.path().join("mock_driver.mjs");
    let args_file = tmp.path().join("argv.json");
    std::fs::write(
        &driver,
        format!(
            "import fs from 'node:fs';\nfs.writeFileSync({}, JSON.stringify(process.argv.slice(2)));\nconst shots=[];const mat=[];for(const vp of ['375x812','768x1024','1280x800','1440x900'])for(const theme of ['light','dark']){{shots.push({{viewport:vp,theme,dpr:2}});mat.push({{viewport:vp,theme,dpr:2,overflowPx:0,hasOverflow:false}});}}console.log(JSON.stringify({{success:true,screenshot_count:8,screenshots:shots,a11y:{{critical_serious_count:0,violations:[]}},shifts:{{cls:0,matrix:mat,overflow_375px:{{overflowPx:0}}}},console_error_count:0,page_error_count:0,teardown:{{lingering_count:0}}}}));\n",
            serde_json::to_string(&args_file.to_string_lossy().to_string()).unwrap()
        ),
    )
    .expect("write driver");

    let (handle, _engine) = start_test_gw().await;
    let state = Arc::clone(&handle.state);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let req = QaRunRequest {
        url: Some(format!("http://{addr}/page")),
        mode: QaRunMode::Browser,
        driver_script: Some(driver.to_string_lossy().to_string()),
        max_iterations: Some(1),
        ..Default::default()
    };
    let _ = execute_qa_run_with_ledger(Some(&state), req)
        .await
        .expect("qa run");
    let argv: Vec<String> =
        serde_json::from_slice(&std::fs::read(&args_file).expect("read argv")).expect("json");
    assert!(
        argv.iter().any(|a| a == "--proxy-server"),
        "qa_loop browser mode with GatewayHttpState must pass --proxy-server, got argv={argv:?}"
    );
    drop(listener);
    handle.shutdown().await;
}

#[tokio::test]
async fn wave6_qa_loop_rejects_incomplete_matrix_and_mobile_dark_overflow() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Missing 1280x800 pair / 1x DPR must fail closed
    let d_inc = tmp.path().join("inc.mjs");
    std::fs::write(
        &d_inc,
        "console.log(JSON.stringify({success:true,screenshot_count:2,screenshots:[{viewport:'375x812',theme:'light',dpr:1}],a11y:{critical_serious_count:0,violations:[]},shifts:{cls:0,matrix:[],overflow_375px:{overflowPx:0}},console_error_count:0,page_error_count:0,teardown:{lingering_count:0}}));
",
    )
    .expect("write inc");
    let r_inc = execute_qa_run_with_ledger(
        None,
        QaRunRequest {
            url: Some("http://127.0.0.1:9/".to_owned()),
            mode: QaRunMode::Browser,
            driver_script: Some(d_inc.to_string_lossy().to_string()),
            max_iterations: Some(1),
            ..Default::default()
        },
    )
    .await
    .expect("qa inc");
    assert!(!r_inc.passed, "incomplete/1x viewport matrix must fail QA");
    assert!(
        r_inc
            .blocking_reasons
            .iter()
            .any(|r| r.contains("viewport matrix incomplete")),
        "expected viewport matrix reason, got {:?}",
        r_inc.blocking_reasons
    );

    // 2. Overflow strictly in 375x812 dark mode (light=0) must fail closed
    let d_dark = tmp.path().join("dark.mjs");
    std::fs::write(
        &d_dark,
        "const shots=[];const mat=[];for(const vp of ['375x812','768x1024','1280x800','1440x900'])for(const theme of ['light','dark']){shots.push({viewport:vp,theme,dpr:2});mat.push({viewport:vp,theme,dpr:2,overflowPx:(vp==='375x812'&&theme==='dark')?145:0,hasOverflow:(vp==='375x812'&&theme==='dark')});}console.log(JSON.stringify({success:true,screenshot_count:8,screenshots:shots,a11y:{critical_serious_count:0,violations:[]},shifts:{cls:0,matrix:mat,overflow_375px:{overflowPx:0}},console_error_count:0,page_error_count:0,teardown:{lingering_count:0}}));
",
    )
    .expect("write dark");
    let r_dark = execute_qa_run_with_ledger(
        None,
        QaRunRequest {
            url: Some("http://127.0.0.1:9/".to_owned()),
            mode: QaRunMode::Browser,
            driver_script: Some(d_dark.to_string_lossy().to_string()),
            max_iterations: Some(1),
            ..Default::default()
        },
    )
    .await
    .expect("qa dark");
    assert!(!r_dark.passed, "mobile-dark overflow must fail QA");
    assert!(
        r_dark.blocking_reasons.iter().any(|r| r.contains("145px")),
        "expected 145px overflow reason, got {:?}",
        r_dark.blocking_reasons
    );
}

#[test]
fn rev3_a2ui_rejects_backslash_protocol_relative_urls() {
    for bad_url in [
        "/\\evil.example/x",
        "\\\\evil.example/x",
        "\\evil.example/x",
    ] {
        let msgs = vec![
            json!({
                "surfaceUpdate": {
                    "surfaceId": "s-bs",
                    "components": [{
                        "id": "b1",
                        "component": { "Button": { "label": "Go", "url": bad_url } }
                    }]
                }
            }),
            json!({ "beginRendering": { "surfaceId": "s-bs", "root": "b1" } }),
        ];
        assert!(
            validate_a2ui_messages(&msgs).is_err(),
            "backslash URL {bad_url:?} must be rejected"
        );
    }
}

#[tokio::test]
async fn rev3_qa_loop_rejects_lighthouse_with_state_and_missing_screenshots() {
    let (handle, engine) = start_test_gw().await;
    let state = Arc::clone(&handle.state);
    // 1. Live gateway state + milestone_lighthouse: true must return InvalidRequest immediately.
    let res_lh = execute_qa_run_with_ledger(
        Some(&state),
        QaRunRequest {
            url: Some("http://127.0.0.1:9/".to_owned()),
            mode: QaRunMode::Browser,
            milestone_lighthouse: true,
            max_iterations: Some(1),
            ..Default::default()
        },
    )
    .await;
    assert!(
        matches!(res_lh, Err(athena_gateway::GatewayError::InvalidRequest(_))),
        "expected InvalidRequest for milestone_lighthouse with live gateway state, got {res_lh:?}"
    );
    let _ = engine;
    handle.shutdown().await;

    // 2. Missing screenshots array must fail closed.
    let tmp = tempfile::tempdir().expect("tempdir");
    let d_missing = tmp.path().join("missing_shots.mjs");
    std::fs::write(
        &d_missing,
        "console.log(JSON.stringify({success:true,a11y:{critical_serious_count:0,violations:[]},shifts:{cls:0,matrix:[],overflow_375px:{overflowPx:0}},console_error_count:0,page_error_count:0,teardown:{lingering_count:0}}));\n",
    )
    .expect("write missing_shots");
    let r = execute_qa_run_with_ledger(
        None,
        QaRunRequest {
            url: Some("http://127.0.0.1:9/".to_owned()),
            mode: QaRunMode::Browser,
            driver_script: Some(d_missing.to_string_lossy().to_string()),
            max_iterations: Some(1),
            ..Default::default()
        },
    )
    .await
    .expect("qa run");
    assert!(!r.passed, "missing screenshots array must fail closed");
    assert!(
        r.blocking_reasons
            .iter()
            .any(|msg| msg.contains("missing required screenshots array")),
        "unexpected reasons: {:?}",
        r.blocking_reasons
    );
}
