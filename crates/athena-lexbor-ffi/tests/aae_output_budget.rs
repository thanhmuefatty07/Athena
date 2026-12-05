#![deny(unsafe_code)]

use athena_core::{CoreError, ProjectionOptions, aae, projection};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use url::Url;

struct MeteredSystem;

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);

fn record_allocation(bytes: usize) {
    let live = LIVE_BYTES.fetch_add(bytes, Ordering::Relaxed) + bytes;
    PEAK_BYTES.fetch_max(live, Ordering::Relaxed);
}

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for MeteredSystem {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_allocation(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record_allocation(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let resized = unsafe { System.realloc(ptr, layout, new_size) };
        if !resized.is_null() {
            if new_size >= layout.size() {
                record_allocation(new_size - layout.size());
            } else {
                LIVE_BYTES.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        resized
    }
}

#[global_allocator]
static ALLOCATOR: MeteredSystem = MeteredSystem;

#[test]
fn over_budget_aae_export_stays_under_1mib_temporary_heap() {
    let base = Url::parse("https://example.org/").unwrap();
    let html = format!("<p>{}</p>", "\u{1}".repeat(2_900_000));
    let doc = projection::project_html(&html, &base, &ProjectionOptions::default()).unwrap();
    assert_eq!(doc.chunks.len(), 1);
    assert!(doc.chunks[0].text.len() >= 2_900_000);
    drop(html);

    let small_doc =
        projection::project_html("<p>small</p>", &base, &ProjectionOptions::default()).unwrap();
    let small_out = aae::export_jsonl_with_limit(&small_doc, &base, 1, 4096).unwrap();
    assert!(small_out.len() < 4096);
    drop(small_out);
    drop(small_doc);

    let before = LIVE_BYTES.load(Ordering::Relaxed);
    PEAK_BYTES.store(before, Ordering::Relaxed);
    let result = aae::export_jsonl_with_limit(&doc, &base, 1, 4096);
    let peak = PEAK_BYTES.load(Ordering::Relaxed);

    let err = result.expect_err("oversized escaped block must exceed 4096-byte budget");
    assert!(matches!(err, CoreError::BudgetExceeded { .. }), "{err:?}");
    let temporary_peak = peak.saturating_sub(before);
    assert!(
        temporary_peak < 1024 * 1024,
        "over-budget AAE export allocated {temporary_peak} temporary bytes (>= 1 MiB)"
    );
}
