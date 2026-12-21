use crate::error::{SandboxError, SandboxResult};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use wasmtime::Engine;
use wasmtime::component::{Component, InstancePre, Linker};

/// Wasmtime crate version string used to namespace AOT cache keys.
pub const WASMTIME_VERSION: &str = env!("ATHENA_WASMTIME_VERSION");

/// Host target triple identifier used to namespace AOT cache keys.
pub fn host_target_triple() -> String {
    format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS)
}

/// Deterministic cache key: `blake3(wasm_bytes) + wasmtime_version + target_triple`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub wasm_blake3_hex: String,
    pub wasmtime_version: String,
    pub target_triple: String,
}

impl CacheKey {
    /// Computes the canonical cache key for raw component bytes.
    pub fn from_wasm_bytes(wasm_bytes: &[u8]) -> Self {
        Self::with_metadata(wasm_bytes, WASMTIME_VERSION, host_target_triple())
    }

    /// Computes a cache key with explicit `wasmtime_version` and `target_triple`
    /// (useful for deterministic cross-version/cross-target invalidation tests).
    pub fn with_metadata(
        wasm_bytes: &[u8],
        wasmtime_version: impl Into<String>,
        target_triple: impl Into<String>,
    ) -> Self {
        let digest = blake3::hash(wasm_bytes);
        Self {
            wasm_blake3_hex: digest.to_hex().to_string(),
            wasmtime_version: wasmtime_version.into(),
            target_triple: target_triple.into(),
        }
    }

    /// Stable filename/lookup identifier (`<blake3>_wt<ver>_<triple>`).
    pub fn canonical_id(&self) -> String {
        fn sanitize_segment(raw: &str) -> String {
            let mut out = String::with_capacity(raw.len());
            for ch in raw.chars() {
                if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
                    out.push(ch);
                } else {
                    out.push('_');
                }
            }
            while out.contains("..") {
                out = out.replace("..", "_");
            }
            let trimmed = out.trim_start_matches('.');
            if trimmed.is_empty() {
                "unknown".to_owned()
            } else {
                trimmed.to_owned()
            }
        }
        let safe_hash = sanitize_segment(&self.wasm_blake3_hex);
        let safe_ver = sanitize_segment(&self.wasmtime_version);
        let safe_triple = sanitize_segment(&self.target_triple);
        format!("{safe_hash}_wt{safe_ver}_{safe_triple}")
    }

    /// Path for the `.cwasm` AOT precompiled artifact inside `cache_dir`.
    pub fn cwasm_path(&self, cache_dir: &Path) -> PathBuf {
        cache_dir.join(format!("{}.cwasm", self.canonical_id()))
    }
}

/// Cached compiled component + pre-linked `InstancePre` (zero `unsafe`).
pub struct CachedComponent<T: 'static> {
    pub key: CacheKey,
    pub component: Component,
    pub instance_pre: InstancePre<T>,
    pub cwasm_path: Option<PathBuf>,
}

impl<T: 'static> Clone for CachedComponent<T> {
    fn clone(&self) -> Self {
        Self {
            key: self.key.clone(),
            component: self.component.clone(),
            instance_pre: self.instance_pre.clone(),
            cwasm_path: self.cwasm_path.clone(),
        }
    }
}

/// Statistics for cache observability and benchmark verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub entries: usize,
    pub cwasm_artifacts_written: u64,
}

/// Safe in-memory `InstancePre` + `.cwasm` AOT disk-artifact cache.
///
/// Because `crates/Cargo.toml` sets `unsafe_code = "forbid"` and Wasmtime's
/// `Component::deserialize` is `unsafe`, we pair Wasmtime's built-in safe disk
/// `wasmtime::Cache` + optional safe `Engine::precompile_component` `.cwasm`
/// disk artifacts with an in-memory `InstancePre` cache for sub-50 µs pooled
/// instantiation with zero `unsafe`.
pub struct ComponentCache<T: 'static> {
    capacity: usize,
    cache_dir: Option<PathBuf>,
    entries: RwLock<HashMap<CacheKey, Arc<CachedComponent<T>>>>,
    hits: AtomicU64,
    misses: AtomicU64,
    cwasm_written: AtomicU64,
}

impl<T: 'static> ComponentCache<T> {
    pub fn new(capacity: usize, cache_dir: Option<PathBuf>) -> Self {
        Self {
            capacity: capacity.max(1),
            cache_dir,
            entries: RwLock::new(HashMap::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            cwasm_written: AtomicU64::new(0),
        }
    }

    /// Retrieves a cached `CachedComponent` or compiles + pre-links it safely.
    pub fn get_or_compile(
        &self,
        engine: &Engine,
        linker: &Linker<T>,
        wasm_bytes: &[u8],
    ) -> SandboxResult<Arc<CachedComponent<T>>> {
        let key = CacheKey::from_wasm_bytes(wasm_bytes);
        if let Ok(guard) = self.entries.read()
            && let Some(hit) = guard.get(&key)
        {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(Arc::clone(hit));
        }

        self.misses.fetch_add(1, Ordering::Relaxed);

        let component = Component::from_binary(engine, wasm_bytes)
            .map_err(|e| SandboxError::Compilation(format!("Component::from_binary: {e}")))?;
        let instance_pre = linker
            .instantiate_pre(&component)
            .map_err(|e| SandboxError::Compilation(format!("Linker::instantiate_pre: {e}")))?;

        let cwasm_path = if let Some(dir) = &self.cache_dir {
            Some(self.ensure_cwasm_artifact(engine, dir, &key, wasm_bytes)?)
        } else {
            None
        };

        let entry = Arc::new(CachedComponent {
            key: key.clone(),
            component,
            instance_pre,
            cwasm_path,
        });

        if let Ok(mut guard) = self.entries.write() {
            if guard.len() >= self.capacity
                && !guard.contains_key(&key)
                && let Some(evict_key) = guard.keys().next().cloned()
            {
                guard.remove(&evict_key);
            }
            guard.insert(key, Arc::clone(&entry));
        }

        Ok(entry)
    }

    fn ensure_cwasm_artifact(
        &self,
        engine: &Engine,
        dir: &Path,
        key: &CacheKey,
        wasm_bytes: &[u8],
    ) -> SandboxResult<PathBuf> {
        std::fs::create_dir_all(dir)
            .map_err(|e| SandboxError::Cache(format!("create_dir_all {}: {e}", dir.display())))?;
        let target = key.cwasm_path(dir);
        if target.exists() {
            return Ok(target);
        }

        let precompiled = engine
            .precompile_component(wasm_bytes)
            .map_err(|e| SandboxError::Cache(format!("precompile_component: {e}")))?;

        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let mut attempt = 0u32;
        let tmp = loop {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = dir.join(format!(
                ".{}.tmp.{}.{}",
                key.canonical_id(),
                std::process::id(),
                seq
            ));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(mut f) => {
                    use std::io::Write;
                    if let Err(e) = f.write_all(&precompiled) {
                        let _ = std::fs::remove_file(&candidate);
                        return Err(SandboxError::Cache(format!(
                            "write {}: {e}",
                            candidate.display()
                        )));
                    }
                    break candidate;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 16 => {
                    attempt += 1;
                }
                Err(e) => {
                    return Err(SandboxError::Cache(format!(
                        "create temp {}: {e}",
                        candidate.display()
                    )));
                }
            }
        };
        if let Err(e) = std::fs::rename(&tmp, &target) {
            let _ = std::fs::remove_file(&tmp);
            return Err(SandboxError::Cache(format!(
                "rename {}: {e}",
                target.display()
            )));
        }
        self.cwasm_written.fetch_add(1, Ordering::Relaxed);
        Ok(target)
    }

    /// Returns snapshot cache hit/miss/entry statistics.
    pub fn stats(&self) -> CacheStats {
        let entries = self.entries.read().map(|g| g.len()).unwrap_or(0);
        CacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            entries,
            cwasm_artifacts_written: self.cwasm_written.load(Ordering::Relaxed),
        }
    }
}
