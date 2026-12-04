//! Tightly isolated allocator, C-heap, thread CPU clock, and OS memory probes.
//!
//! This is the ONLY module in `athena-arena` permitted to use `unsafe`, strictly
//! for `GlobalAlloc` forwarding, `CLOCK_THREAD_CPUTIME_ID`, `pthread_self`, and
//! OS kernel RSS/PSS (`mach task_info` on macOS). Every `unsafe` block carries an
//! explicit `// SAFETY:` justification.

#![deny(unsafe_op_in_unsafe_fn)]

use athena_lexbor_adapter_research::{
    LexborHeapCounters, lexbor_current_live_bytes, lexbor_set_growth_hook,
    lexbor_shim_heap_counters, lexbor_shim_reset_and_enable_metering,
};
use serde::{Deserialize, Serialize};
use std::alloc::{GlobalAlloc, Layout};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicUsize, Ordering};

// Compile-time allocator backend selection with deterministic precedence so `--all-features`
// compiles cleanly while single-allocator features (`alloc-jemalloc`, `alloc-mimalloc`,
// `alloc-snmalloc`, `alloc-system`) select the exact target allocator.
#[cfg(feature = "alloc-snmalloc")]
static BACKING_ALLOC: snmalloc_rs::SnMalloc = snmalloc_rs::SnMalloc;
#[cfg(all(feature = "alloc-mimalloc", not(feature = "alloc-snmalloc")))]
static BACKING_ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;
#[cfg(all(
    feature = "alloc-jemalloc",
    not(feature = "alloc-snmalloc"),
    not(feature = "alloc-mimalloc")
))]
static BACKING_ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(not(any(
    feature = "alloc-snmalloc",
    feature = "alloc-mimalloc",
    feature = "alloc-jemalloc"
)))]
static BACKING_ALLOC: std::alloc::System = std::alloc::System;

/// Returns the canonical name of the compile-time allocator backing [`MeteredAllocator`].
#[must_use]
pub const fn active_allocator_name() -> &'static str {
    #[cfg(feature = "alloc-snmalloc")]
    {
        "snmalloc"
    }
    #[cfg(all(feature = "alloc-mimalloc", not(feature = "alloc-snmalloc")))]
    {
        "mimalloc"
    }
    #[cfg(all(
        feature = "alloc-jemalloc",
        not(feature = "alloc-snmalloc"),
        not(feature = "alloc-mimalloc")
    ))]
    {
        "jemalloc"
    }
    #[cfg(not(any(
        feature = "alloc-snmalloc",
        feature = "alloc-mimalloc",
        feature = "alloc-jemalloc"
    )))]
    {
        "system"
    }
}

/// Global allocator wrapper tracking live/peak Rust heap bytes and simultaneous
/// Rust + C-heap (`sup_t (R(t) + C(t))`) peaks during scoped memory measurements.
pub struct MeteredAllocator;

static METERED_ALLOC_INSTALLED: AtomicBool = AtomicBool::new(false);
static RUST_LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static TRACKING_PTHREAD: AtomicUsize = AtomicUsize::new(0);
static TRACKED_ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static TRACKED_DEALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static TRACKED_REALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static TRACKED_RUST_LIVE_DELTA: AtomicIsize = AtomicIsize::new(0);
static TRACKED_RUST_PEAK_DELTA: AtomicUsize = AtomicUsize::new(0);
static TRACKING_BASE_C: AtomicUsize = AtomicUsize::new(0);
static COMBINED_PEAK_LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static IN_GROWTH_SAMPLE: AtomicBool = AtomicBool::new(false);
static SCOPE_OWNER_PTHREAD: AtomicUsize = AtomicUsize::new(0);
static SCOPE_LOCK: Mutex<()> = Mutex::new(());

#[inline]
fn atomic_saturating_sub(target: &AtomicUsize, delta: usize) {
    let mut prev = target.load(Ordering::Relaxed);
    loop {
        let next = prev.saturating_sub(delta);
        match target.compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => prev = actual,
        }
    }
}

#[inline]
fn update_atomic_max(target: &AtomicUsize, val: usize) {
    let mut prev = target.load(Ordering::Relaxed);
    while val > prev {
        match target.compare_exchange_weak(prev, val, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => prev = actual,
        }
    }
}

#[inline]
#[allow(unsafe_code)]
fn current_pthread_token() -> usize {
    #[cfg(unix)]
    {
        // SAFETY: `libc::pthread_self()` returns the calling thread handle without allocating
        // or dereferencing any pointer.
        let raw = unsafe { libc::pthread_self() } as usize;
        if raw == 0 { 1 } else { raw }
    }
    #[cfg(not(unix))]
    {
        1
    }
}

#[inline]
fn sample_combined_peak_from_rust_delta(rust_delta: usize) {
    if IN_GROWTH_SAMPLE
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        let c_delta =
            lexbor_current_live_bytes().saturating_sub(TRACKING_BASE_C.load(Ordering::Relaxed));
        update_atomic_max(
            &COMBINED_PEAK_LIVE_BYTES,
            rust_delta.saturating_add(c_delta),
        );
        IN_GROWTH_SAMPLE.store(false, Ordering::Release);
    }
}

#[inline]
fn record_tracked_alloc(bytes: usize) {
    let tracked = TRACKING_PTHREAD.load(Ordering::Relaxed);
    if tracked != 0 && current_pthread_token() == tracked {
        TRACKED_ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        let step = bytes as isize;
        let cur = TRACKED_RUST_LIVE_DELTA.fetch_add(step, Ordering::Relaxed) + step;
        let rust_delta = cur.max(0) as usize;
        update_atomic_max(&TRACKED_RUST_PEAK_DELTA, rust_delta);
        sample_combined_peak_from_rust_delta(rust_delta);
    }
}

extern "C" fn on_lexbor_c_heap_growth(c_live: usize) {
    let tracked = TRACKING_PTHREAD.load(Ordering::Relaxed);
    if tracked != 0 && current_pthread_token() == tracked {
        let rust_delta = TRACKED_RUST_LIVE_DELTA.load(Ordering::Relaxed).max(0) as usize;
        let c_delta = c_live.saturating_sub(TRACKING_BASE_C.load(Ordering::Relaxed));
        update_atomic_max(
            &COMBINED_PEAK_LIVE_BYTES,
            rust_delta.saturating_add(c_delta),
        );
    }
}

#[allow(unsafe_code)]
// SAFETY: `MeteredAllocator` forwards every allocation, deallocation, and reallocation
// identically to the compile-time selected `BACKING_ALLOC` (`System`, `Jemalloc`, `MiMalloc`,
// or `SnMalloc`) without altering layout, alignment, or ownership invariants.
unsafe impl GlobalAlloc for MeteredAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        METERED_ALLOC_INSTALLED.store(true, Ordering::Relaxed);
        // SAFETY: Caller upholds `GlobalAlloc::alloc` preconditions; forwarded identically.
        let ptr = unsafe { BACKING_ALLOC.alloc(layout) };
        if !ptr.is_null() {
            RUST_LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
            record_tracked_alloc(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        METERED_ALLOC_INSTALLED.store(true, Ordering::Relaxed);
        // SAFETY: Caller upholds `GlobalAlloc::alloc_zeroed` preconditions; forwarded identically.
        let ptr = unsafe { BACKING_ALLOC.alloc_zeroed(layout) };
        if !ptr.is_null() {
            RUST_LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
            record_tracked_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Caller upholds `GlobalAlloc::dealloc` preconditions; forwarded identically.
        unsafe { BACKING_ALLOC.dealloc(ptr, layout) };
        atomic_saturating_sub(&RUST_LIVE_BYTES, layout.size());
        let tracked = TRACKING_PTHREAD.load(Ordering::Relaxed);
        if tracked != 0 && current_pthread_token() == tracked {
            TRACKED_DEALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
            TRACKED_RUST_LIVE_DELTA.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Caller upholds `GlobalAlloc::realloc` preconditions; forwarded identically.
        let new_ptr = unsafe { BACKING_ALLOC.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            if new_size >= layout.size() {
                RUST_LIVE_BYTES.fetch_add(new_size - layout.size(), Ordering::Relaxed);
            } else {
                atomic_saturating_sub(&RUST_LIVE_BYTES, layout.size() - new_size);
            }
            let tracked = TRACKING_PTHREAD.load(Ordering::Relaxed);
            if tracked != 0 && current_pthread_token() == tracked {
                TRACKED_REALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
                let signed_diff = (new_size as isize) - (layout.size() as isize);
                let cur =
                    TRACKED_RUST_LIVE_DELTA.fetch_add(signed_diff, Ordering::Relaxed) + signed_diff;
                if signed_diff > 0 {
                    let rust_delta = cur.max(0) as usize;
                    update_atomic_max(&TRACKED_RUST_PEAK_DELTA, rust_delta);
                    sample_combined_peak_from_rust_delta(rust_delta);
                }
            }
        }
        new_ptr
    }
}

/// Returns `true` when `#[global_allocator]` is wired to [`MeteredAllocator`].
#[must_use]
pub fn is_metered_allocator_active() -> bool {
    METERED_ALLOC_INSTALLED.load(Ordering::Relaxed)
}

/// Returns current process-wide live Rust bytes tracked by [`MeteredAllocator`].
#[must_use]
pub fn current_rust_live_bytes() -> u64 {
    RUST_LIVE_BYTES.load(Ordering::Relaxed) as u64
}

/// Returns current live C-heap bytes tracked by the pinned Lexbor shim.
#[must_use]
pub fn current_c_heap_live_bytes() -> u64 {
    lexbor_current_live_bytes() as u64
}

/// Read the calling thread's CPU execution clock in nanoseconds (`CLOCK_THREAD_CPUTIME_ID`).
/// Excludes sleep/blocking wait so IPC or scheduling stalls cannot pollute CPU time.
#[allow(unsafe_code)]
#[must_use]
pub fn read_thread_cpu_time_ns() -> Option<u64> {
    #[cfg(unix)]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid, properly aligned writable `libc::timespec`.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
        if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
            let secs = ts.tv_sec as u64;
            let nanos = ts.tv_nsec as u64;
            return Some(secs.saturating_mul(1_000_000_000).saturating_add(nanos));
        }
        None
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// OS memory and Linux `cgroups v2` snapshot for unified Rust+C+OS accounting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct OsMemorySnapshot {
    pub rss_bytes: u64,
    pub pss_bytes: u64,
    pub phys_footprint_bytes: u64,
    pub cgroup_limit_bytes: u64,
    pub cgroup_memory_peak_bytes: u64,
    pub psi_available: bool,
    pub psi_some_avg10: f64,
    pub psi_full_avg10: f64,
    pub oom_events: u64,
}

/// Read OS resident/PSS/footprint memory and (on Linux) `cgroups v2` memory & PSI counters.
#[allow(unsafe_code)]
#[must_use]
pub fn read_os_memory_snapshot() -> OsMemorySnapshot {
    #[cfg(target_os = "macos")]
    {
        #[repr(C)]
        #[derive(Default)]
        struct TaskVmInfo {
            virtual_size: u64,
            region_count: i32,
            page_size: i32,
            resident_size: u64,
            resident_size_peak: u64,
            device: u64,
            device_peak: u64,
            internal: u64,
            internal_peak: u64,
            external: u64,
            external_peak: u64,
            reusable: u64,
            reusable_peak: u64,
            purgeable_volatile_pmap: u64,
            purgeable_volatile_resident: u64,
            purgeable_volatile_virtual: u64,
            compressed: u64,
            compressed_peak: u64,
            compressed_lifetime: u64,
            phys_footprint: u64,
        }

        const TASK_VM_INFO: u32 = 22;
        #[allow(deprecated)]
        unsafe extern "C" {
            fn mach_task_self() -> u32;
            fn task_info(
                target_task: u32,
                flavor: u32,
                task_info_out: *mut libc::c_void,
                task_info_out_cnt: *mut u32,
            ) -> i32;
        }

        let mut info = TaskVmInfo::default();
        let mut count = (std::mem::size_of::<TaskVmInfo>() / std::mem::size_of::<u32>()) as u32;
        // SAFETY: `info` has size `count * 4` bytes matching `TASK_VM_INFO` layout on Darwin ARM64/x86_64.
        let kr = unsafe {
            task_info(
                mach_task_self(),
                TASK_VM_INFO,
                (&mut info as *mut TaskVmInfo).cast(),
                &mut count,
            )
        };
        let (rss_bytes, footprint) = if kr == 0 {
            let rss = info.resident_size.max(info.phys_footprint);
            let fp = if info.phys_footprint > 0 {
                info.phys_footprint
            } else {
                info.internal
            };
            (rss, fp)
        } else {
            let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
            // SAFETY: `usage` is a valid writable `libc::rusage` pointer.
            let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
            if rc == 0 {
                // SAFETY: `getrusage` returned 0, initializing `usage`.
                let ru = unsafe { usage.assume_init() };
                let b = ru.ru_maxrss.max(0) as u64;
                (b, b)
            } else {
                (0, 0)
            }
        };

        OsMemorySnapshot {
            rss_bytes,
            pss_bytes: footprint,
            phys_footprint_bytes: footprint,
            cgroup_limit_bytes: 0,
            cgroup_memory_peak_bytes: 0,
            psi_available: false,
            psi_some_avg10: 0.0,
            psi_full_avg10: 0.0,
            oom_events: 0,
        }
    }

    #[cfg(target_os = "linux")]
    {
        let mut snap = OsMemorySnapshot::default();
        if let Ok(rollup) = std::fs::read_to_string("/proc/self/smaps_rollup") {
            let parse_kib = |line: &str| -> u64 {
                line.split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0)
            };
            for line in rollup.lines() {
                if line.starts_with("Rss:") {
                    snap.rss_bytes = parse_kib(line).saturating_mul(1024);
                } else if line.starts_with("Pss:") {
                    snap.pss_bytes = parse_kib(line).saturating_mul(1024);
                }
            }
            snap.phys_footprint_bytes = if snap.pss_bytes > 0 {
                snap.pss_bytes
            } else {
                snap.rss_bytes
            };
        }
        if let Ok(raw_max) = std::fs::read_to_string("/sys/fs/cgroup/memory.max") {
            if let Ok(v) = raw_max.trim().parse::<u64>() {
                snap.cgroup_limit_bytes = v;
            }
        }
        if let Ok(raw_peak) = std::fs::read_to_string("/sys/fs/cgroup/memory.peak") {
            if let Ok(v) = raw_peak.trim().parse::<u64>() {
                snap.cgroup_memory_peak_bytes = v;
            }
        }
        if let Ok(raw_events) = std::fs::read_to_string("/sys/fs/cgroup/memory.events") {
            for line in raw_events.lines() {
                if let Some(rest) = line.strip_prefix("oom_kill ") {
                    snap.oom_events = rest.trim().parse::<u64>().unwrap_or(0);
                }
            }
        }
        if let Ok(raw_psi) = std::fs::read_to_string("/sys/fs/cgroup/memory.pressure") {
            let mut some_avg10 = 0.0f64;
            let mut full_avg10 = 0.0f64;
            let mut saw_any = false;
            for line in raw_psi.lines() {
                for tok in line.split_whitespace() {
                    if let Some(v) = tok.strip_prefix("avg10=")
                        && let Ok(parsed) = v.parse::<f64>()
                        && parsed.is_finite()
                    {
                        if line.starts_with("some ") {
                            some_avg10 = parsed.max(0.0);
                            saw_any = true;
                        } else if line.starts_with("full ") {
                            full_avg10 = parsed.max(0.0);
                            saw_any = true;
                        }
                    }
                }
            }
            if saw_any {
                snap.psi_available = true;
                snap.psi_some_avg10 = some_avg10;
                snap.psi_full_avg10 = full_avg10;
            }
        }
        snap
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        OsMemorySnapshot::default()
    }
}

/// Unified Rust + C + OS memory measurement emitted by [`measure_memory_scope`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryMeasurement {
    pub allocator: String,
    pub metered_allocator_active: bool,
    pub rust_heap_live_bytes: u64,
    pub rust_heap_peak_bytes: u64,
    pub c_heap_live_bytes: u64,
    pub c_heap_peak_bytes: u64,
    pub c_heap_alloc_calls: u64,
    pub combined_peak_bytes: u64,
    pub rss_bytes: u64,
    pub pss_bytes: u64,
    pub cgroup_limit_bytes: u64,
    pub cgroup_memory_peak_bytes: u64,
    pub psi_available: bool,
    pub psi_some_avg10: f64,
    pub psi_full_avg10: f64,
    pub faf_end: f64,
    pub oom_events: u64,
}

struct ScopeResetGuard;

impl Drop for ScopeResetGuard {
    fn drop(&mut self) {
        TRACKING_PTHREAD.store(0, Ordering::SeqCst);
        SCOPE_OWNER_PTHREAD.store(0, Ordering::Release);
        lexbor_set_growth_hook(None);
    }
}

/// Measure exact Rust heap delta/peak, Lexbor C-heap counters/peak, simultaneous
/// `sup_t (R(t) + C(t))`, OS RSS/PSS, and `FAF_end` across closure `f`.
///
/// Reentrant-safe: if invoked nested inside an active `measure_memory_scope` on the
/// same thread, captures the inner measurement without deadlocking or clobbering the
/// outer scope's tracking state.
pub fn measure_memory_scope<T, F>(f: F) -> (T, MemoryMeasurement)
where
    F: FnOnce() -> T,
{
    let me = current_pthread_token();
    if SCOPE_OWNER_PTHREAD.load(Ordering::Acquire) == me {
        // Reentrant nested scope on the same thread: measure without re-locking or resetting
        // the active outer tracking guard.
        let before_rust_live = TRACKED_RUST_LIVE_DELTA.load(Ordering::SeqCst);
        let before_c = lexbor_shim_heap_counters();
        let output = f();
        let after_rust_live = TRACKED_RUST_LIVE_DELTA.load(Ordering::SeqCst);
        let rust_peak = TRACKED_RUST_PEAK_DELTA.load(Ordering::SeqCst) as u64;
        let rust_live = after_rust_live.saturating_sub(before_rust_live).max(0) as u64;
        let c_counters = lexbor_shim_heap_counters();
        let c_peak = c_counters.peak_bytes as u64;
        let c_live = c_counters.live_bytes as u64;
        let combined_peak = (COMBINED_PEAK_LIVE_BYTES.load(Ordering::SeqCst) as u64)
            .max(rust_peak)
            .max(c_peak);
        let os_snap = read_os_memory_snapshot();
        let denom = rust_live.saturating_add(c_live).max(combined_peak).max(1) as f64;
        let resident = os_snap.pss_bytes.max(os_snap.rss_bytes) as f64;
        let faf_end = if resident > 0.0 {
            (resident / denom).max(1.0)
        } else {
            1.0
        };
        let measurement = MemoryMeasurement {
            allocator: active_allocator_name().to_owned(),
            metered_allocator_active: is_metered_allocator_active(),
            rust_heap_live_bytes: rust_live,
            rust_heap_peak_bytes: rust_peak,
            c_heap_live_bytes: c_live,
            c_heap_peak_bytes: c_peak,
            c_heap_alloc_calls: c_counters.alloc_calls.saturating_sub(before_c.alloc_calls) as u64,
            combined_peak_bytes: combined_peak,
            rss_bytes: os_snap.rss_bytes,
            pss_bytes: os_snap.pss_bytes,
            cgroup_limit_bytes: os_snap.cgroup_limit_bytes,
            cgroup_memory_peak_bytes: os_snap.cgroup_memory_peak_bytes,
            psi_available: os_snap.psi_available,
            psi_some_avg10: os_snap.psi_some_avg10,
            psi_full_avg10: os_snap.psi_full_avg10,
            faf_end,
            oom_events: os_snap.oom_events,
        };
        return (output, measurement);
    }

    let _lock = SCOPE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    SCOPE_OWNER_PTHREAD.store(me, Ordering::Release);
    let _reset = ScopeResetGuard;

    let _before_c: LexborHeapCounters = lexbor_shim_reset_and_enable_metering();
    let base_c = lexbor_current_live_bytes();

    TRACKED_ALLOC_CALLS.store(0, Ordering::SeqCst);
    TRACKED_DEALLOC_CALLS.store(0, Ordering::SeqCst);
    TRACKED_REALLOC_CALLS.store(0, Ordering::SeqCst);
    TRACKED_RUST_LIVE_DELTA.store(0, Ordering::SeqCst);
    TRACKED_RUST_PEAK_DELTA.store(0, Ordering::SeqCst);
    TRACKING_BASE_C.store(base_c, Ordering::SeqCst);
    COMBINED_PEAK_LIVE_BYTES.store(0, Ordering::SeqCst);

    lexbor_set_growth_hook(Some(on_lexbor_c_heap_growth));
    TRACKING_PTHREAD.store(me, Ordering::SeqCst);

    let output = f();

    TRACKING_PTHREAD.store(0, Ordering::SeqCst);
    lexbor_set_growth_hook(None);

    let c_counters = lexbor_shim_heap_counters();
    let rust_peak = TRACKED_RUST_PEAK_DELTA.load(Ordering::SeqCst) as u64;
    let rust_live = TRACKED_RUST_LIVE_DELTA.load(Ordering::SeqCst).max(0) as u64;
    let c_peak = c_counters.peak_bytes as u64;
    let c_live = c_counters.live_bytes as u64;
    let combined_peak = (COMBINED_PEAK_LIVE_BYTES.load(Ordering::SeqCst) as u64)
        .max(rust_peak)
        .max(c_peak);
    let os_snap = read_os_memory_snapshot();
    let denom = rust_live.saturating_add(c_live).max(combined_peak).max(1) as f64;
    let resident = os_snap.pss_bytes.max(os_snap.rss_bytes) as f64;
    let faf_end = if resident > 0.0 {
        (resident / denom).max(1.0)
    } else {
        1.0
    };

    let measurement = MemoryMeasurement {
        allocator: active_allocator_name().to_owned(),
        metered_allocator_active: is_metered_allocator_active(),
        rust_heap_live_bytes: rust_live,
        rust_heap_peak_bytes: rust_peak,
        c_heap_live_bytes: c_live,
        c_heap_peak_bytes: c_peak,
        c_heap_alloc_calls: c_counters.alloc_calls as u64,
        combined_peak_bytes: combined_peak,
        rss_bytes: os_snap.rss_bytes,
        pss_bytes: os_snap.pss_bytes,
        cgroup_limit_bytes: os_snap.cgroup_limit_bytes,
        cgroup_memory_peak_bytes: os_snap.cgroup_memory_peak_bytes,
        psi_available: os_snap.psi_available,
        psi_some_avg10: os_snap.psi_some_avg10,
        psi_full_avg10: os_snap.psi_full_avg10,
        faf_end,
        oom_events: os_snap.oom_events,
    };

    (output, measurement)
}
