#![forbid(unsafe_code)]
#![recursion_limit = "256"]
//! Research-only HTTP/1.1 loopback TLS adapter using the locked reqwest and core
//! SingleFlight. This executable does not weaken or replace production networking.

use athena_core_v2::{
    aae,
    network::{FetchError, FetchPolicy, fetch_https},
    orchestrator::{Engine, PipelineError, RequestKey},
    projection::{self, Projection},
    singleflight::{FlightError, SingleFlight},
};
use futures_util::StreamExt;
use reqwest::{Certificate, Client, header, tls::TlsInfo};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{HashSet, VecDeque},
    fs,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};
use url::Url;

const PROTOCOL: &str = "athena-core-research-service/1";
const LAB_HOST: &str = "athena-lab.invalid";
const MAX_INPUT_BYTES: u64 = 1024 * 1024;

fn default_variant() -> String {
    "policy_pool".into()
}
fn default_queue() -> String {
    "reject".into()
}
fn default_policy() -> String {
    "lab-policy".into()
}
fn default_privacy() -> String {
    "anonymous".into()
}
fn default_cache() -> String {
    "bypass".into()
}
fn default_epoch() -> u64 {
    1
}
fn yes() -> bool {
    true
}

fn lock_or_recover<'a, T>(mutex: &'a Mutex<T>) -> std::sync::MutexGuard<'a, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
fn pending_limit() -> usize {
    32
}
fn origin_limit() -> usize {
    4
}
fn entry_limit() -> usize {
    4
}
fn body_limit() -> usize {
    4096
}
fn deadline() -> u64 {
    1000
}
fn lifetime() -> u64 {
    2000
}
fn freshness() -> u64 {
    100
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Lab {
    scope: String,
    host: String,
    address: String,
    ca_pem_path: String,
    peer_der_path: String,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arrival {
    task_id: String,
    at_us: u64,
    source: String,
    tenant: String,
    #[serde(default)]
    query: String,
    #[serde(default = "default_epoch")]
    epoch: u64,
    #[serde(default = "default_policy")]
    policy_id: String,
    #[serde(default = "default_privacy")]
    privacy: String,
    #[serde(default = "default_cache")]
    cache_mode: String,
    #[serde(default)]
    max_body_bytes: Option<usize>,
    #[serde(default)]
    cancel_after_us: Option<u64>,
    #[serde(default)]
    revoke_before: bool,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Revocation {
    at_us: u64,
    tenant: String,
    epoch: u64,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    protocol: String,
    mode: String,
    #[serde(default)]
    lab: Option<Lab>,
    #[serde(default = "default_variant")]
    variant: String,
    #[serde(default = "default_queue")]
    queue_mode: String,
    #[serde(default)]
    arrivals: Vec<Arrival>,
    #[serde(default)]
    revocations: Vec<Revocation>,
    #[serde(default = "pending_limit")]
    max_pending: usize,
    #[serde(default = "origin_limit")]
    max_origin_inflight: usize,
    #[serde(default = "entry_limit")]
    max_pool_entries: usize,
    #[serde(default = "entry_limit")]
    max_cache_entries: usize,
    #[serde(default = "body_limit")]
    max_body_bytes: usize,
    #[serde(default = "deadline")]
    deadline_ms: u64,
    #[serde(default = "lifetime")]
    pool_lifetime_ms: u64,
    #[serde(default = "freshness")]
    fresh_for_ms: u64,
    #[serde(default = "yes")]
    source_singleflight: bool,
    #[serde(default = "yes")]
    representation_singleflight: bool,
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

fn validate(input: &Input) -> Result<(), String> {
    if input.protocol != PROTOCOL
        || !matches!(
            input.mode.as_str(),
            "load" | "journey" | "cancel_leader" | "cancel_follower" | "contracts"
        )
    {
        return Err("unknown protocol or mode".into());
    }
    if input.mode == "contracts" {
        return Ok(());
    }
    let lab = input
        .lab
        .as_ref()
        .ok_or("load requires an explicit local lab")?;
    let address: SocketAddr = lab.address.parse().map_err(|_| "invalid lab address")?;
    if lab.scope != "synthetic-loopback-tls-v1"
        || lab.host != LAB_HOST
        || !address.ip().is_loopback()
        || !address.is_ipv4()
        || address.port() == 0
    {
        return Err("research transport only permits the named synthetic IPv4 loopback lab".into());
    }
    if !matches!(input.variant.as_str(), "client_per_fetch" | "policy_pool")
        || !matches!(input.queue_mode.as_str(), "reject" | "bounded_wait")
        || input.arrivals.is_empty()
        || input.arrivals.len() > 256
        || input.max_pending > 256
        || !(1..=16).contains(&input.max_origin_inflight)
        || !(1..=16).contains(&input.max_pool_entries)
        || !(1..=16).contains(&input.max_cache_entries)
        || !(1..=16384).contains(&input.max_body_bytes)
        || !(1..=10000).contains(&input.deadline_ms)
        || !(1..=30000).contains(&input.pool_lifetime_ms)
        || input.fresh_for_ms > 10000
        || input.revocations.len() > 32
    {
        return Err("invalid or excessive workload/resource bounds".into());
    }
    let mut ids = HashSet::new();
    for request in &input.arrivals {
        if !token(&request.task_id)
            || !ids.insert(&request.task_id)
            || !token(&request.source)
            || !token(&request.tenant)
            || !token(&request.policy_id)
            || !token(&request.privacy)
            || request.query.len() > 256
            || request.at_us > 30_000_000
            || request.cancel_after_us.is_some_and(|n| n > 10_000_000)
            || request
                .max_body_bytes
                .is_some_and(|n| !(1..=16384).contains(&n))
            || !matches!(
                request.cache_mode.as_str(),
                "bypass" | "revalidate" | "fresh"
            )
        {
            return Err("invalid request identity, freshness mode or workload bound".into());
        }
    }
    if input
        .revocations
        .iter()
        .any(|r| r.at_us > 30_000_000 || !token(&r.tenant))
    {
        return Err("invalid revocation timeline".into());
    }
    Ok(())
}

fn read_small(path: impl AsRef<Path>, max: u64) -> Result<Vec<u8>, String> {
    let path = path.as_ref();
    let meta = fs::symlink_metadata(path).map_err(|_| "input is unavailable")?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > max {
        return Err("input is not a bounded regular file".into());
    }
    let bytes = fs::read(path).map_err(|_| "input read failed")?;
    if bytes.len() as u64 > max {
        return Err("input grew beyond its cap".into());
    }
    Ok(bytes)
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct Identity {
    tenant: String,
    privacy: String,
    policy_id: String,
    epoch: u64,
    max_body_bytes: usize,
    deadline_ms: u64,
    address: SocketAddr,
    certificate: String,
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct ContentKey {
    identity: Identity,
    source: String,
}
#[derive(Clone, Hash, PartialEq, Eq)]
struct FlightKey {
    content: ContentKey,
    cache_mode: String,
}
#[derive(Clone, Hash, PartialEq, Eq)]
struct RepresentationKey {
    source: FlightKey,
    query: String,
}

#[derive(Clone)]
struct Content {
    body: String,
    page: Arc<Projection>,
    etag: String,
    status: u16,
    origin_id: Option<usize>,
    peer_verified: bool,
    cache_state: String,
}
#[derive(Clone)]
struct Representation {
    content: Content,
    text: String,
}
struct StoredBody {
    key: ContentKey,
    body: Content,
    stored_at: Instant,
}
struct PooledClient {
    identity: Identity,
    client: Client,
    created_at: Instant,
}

#[derive(Serialize, Default)]
struct OriginTrace {
    attempt_id: usize,
    attempted: bool,
    task_id: String,
    tenant: String,
    epoch: u64,
    source: String,
    queue_start_ns: u64,
    service_start_ns: Option<u64>,
    headers_ns: Option<u64>,
    terminal_ns: u64,
    outcome: String,
    peer: Option<String>,
    peer_verified: bool,
    status: Option<u16>,
    bytes_received: usize,
}

fn ns(start: Instant) -> u64 {
    start.elapsed().as_nanos().min(u64::MAX as u128) as u64
}

struct TraceGuard {
    trace: OriginTrace,
    traces: Arc<Mutex<Vec<OriginTrace>>>,
    start: Instant,
    recorded: bool,
}
impl TraceGuard {
    fn row(&mut self) -> &mut OriginTrace {
        &mut self.trace
    }
}
impl Drop for TraceGuard {
    fn drop(&mut self) {
        if !self.recorded {
            self.recorded = true;
            let mut trace = std::mem::take(&mut self.trace);
            trace.terminal_ns = ns(self.start);
            lock_or_recover(&self.traces).push(trace);
        }
    }
}

struct ActivePermit {
    _permit: OwnedSemaphorePermit,
    active: Arc<AtomicUsize>,
}
impl ActivePermit {
    fn new(permit: OwnedSemaphorePermit, active: Arc<AtomicUsize>, peak: &AtomicUsize) -> Self {
        let now = active.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(now, Ordering::SeqCst);
        Self {
            _permit: permit,
            active,
        }
    }
}
impl Drop for ActivePermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Service {
    input: Input,
    address: SocketAddr,
    ca: Certificate,
    peer_der: Vec<u8>,
    certificate_identity: String,
    start: Instant,
    pending: Arc<Semaphore>,
    origins: Arc<Semaphore>,
    active_pending: Arc<AtomicUsize>,
    active_origins: Arc<AtomicUsize>,
    peak_pending: AtomicUsize,
    peak_origins: AtomicUsize,
    physical_attempts: AtomicUsize,
    source_leaders: AtomicUsize,
    representation_leaders: AtomicUsize,
    client_builds: AtomicUsize,
    authorization_checks: AtomicUsize,
    pool_evictions: AtomicUsize,
    cache_hits: AtomicUsize,
    revoked: Mutex<HashSet<(String, u64)>>,
    cpu: Arc<Semaphore>,
    active_cpu: Arc<AtomicUsize>,
    peak_cpu: AtomicUsize,
    workers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    cpu_traces: Arc<Mutex<Vec<Value>>>,
    pool: Mutex<VecDeque<PooledClient>>,
    cache: Mutex<VecDeque<StoredBody>>,
    sources: SingleFlight<FlightKey, Content, String>,
    representations: SingleFlight<RepresentationKey, Representation, String>,
    traces: Arc<Mutex<Vec<OriginTrace>>>,
}

impl Service {
    fn new(input: Input) -> Result<Self, String> {
        let lab = input.lab.as_ref().ok_or("missing lab")?;
        let pem = read_small(&lab.ca_pem_path, 65536)?;
        let ca = Certificate::from_pem(&pem).map_err(|_| "invalid lab CA certificate")?;
        let peer_der = read_small(&lab.peer_der_path, 65536)?;
        if peer_der.is_empty() {
            return Err("empty peer certificate pin".into());
        }
        let certificate_identity = format!(
            "{}:{}",
            blake3::hash(&pem).to_hex(),
            blake3::hash(&peer_der).to_hex()
        );
        let address = lab.address.parse().map_err(|_| "invalid lab address")?;
        Ok(Self {
            pending: Arc::new(Semaphore::new(input.max_pending)),
            origins: Arc::new(Semaphore::new(input.max_origin_inflight)),
            cpu: Arc::new(Semaphore::new(input.max_origin_inflight)),
            input,
            address,
            ca,
            peer_der,
            certificate_identity,
            start: Instant::now(),
            active_pending: Arc::new(AtomicUsize::new(0)),
            active_origins: Arc::new(AtomicUsize::new(0)),
            peak_pending: AtomicUsize::new(0),
            peak_origins: AtomicUsize::new(0),
            physical_attempts: AtomicUsize::new(0),
            source_leaders: AtomicUsize::new(0),
            representation_leaders: AtomicUsize::new(0),
            client_builds: AtomicUsize::new(0),
            authorization_checks: AtomicUsize::new(0),
            pool_evictions: AtomicUsize::new(0),
            cache_hits: AtomicUsize::new(0),
            revoked: Mutex::new(HashSet::new()),
            pool: Mutex::new(VecDeque::new()),
            active_cpu: Arc::new(AtomicUsize::new(0)),
            peak_cpu: AtomicUsize::new(0),
            workers: Mutex::new(Vec::new()),
            cpu_traces: Arc::new(Mutex::new(Vec::new())),
            cache: Mutex::new(VecDeque::new()),
            sources: SingleFlight::new(),
            representations: SingleFlight::new(),
            traces: Arc::new(Mutex::new(Vec::new())),
        })
    }

    fn identity(&self, request: &Arrival) -> Identity {
        Identity {
            tenant: request.tenant.clone(),
            privacy: request.privacy.clone(),
            policy_id: request.policy_id.clone(),
            epoch: request.epoch,
            max_body_bytes: request.max_body_bytes.unwrap_or(self.input.max_body_bytes),
            deadline_ms: self.input.deadline_ms,
            address: self.address,
            certificate: self.certificate_identity.clone(),
        }
    }

    fn authorize(&self, request: &Arrival) -> Result<(), String> {
        self.authorization_checks.fetch_add(1, Ordering::SeqCst);
        let elapsed_us = self.start.elapsed().as_micros() as u64;
        if lock_or_recover(&self.revoked).contains(&(request.tenant.clone(), request.epoch))
            || self.input.revocations.iter().any(|r| {
                r.tenant == request.tenant && r.epoch == request.epoch && elapsed_us >= r.at_us
            })
        {
            lock_or_recover(&self.pool).retain(|p| {
                p.identity.tenant != request.tenant || p.identity.epoch != request.epoch
            });
            lock_or_recover(&self.cache).retain(|p| {
                p.key.identity.tenant != request.tenant || p.key.identity.epoch != request.epoch
            });
            return Err("revoked".into());
        }
        Ok(())
    }

    fn build_client(&self) -> Result<Client, String> {
        athena_core_v2::network::initialize_tls_provider()
            .map_err(|_| "tls_provider_initialization_error".to_string())?;
        self.client_builds.fetch_add(1, Ordering::SeqCst);
        Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .http1_only()
            .tls_info(true)
            .tls_certs_only([self.ca.clone()])
            .resolve_to_addrs(LAB_HOST, &[self.address])
            .connect_timeout(Duration::from_millis(self.input.deadline_ms))
            .timeout(Duration::from_millis(self.input.deadline_ms))
            .pool_max_idle_per_host(1)
            .pool_idle_timeout(Duration::from_millis(self.input.pool_lifetime_ms))
            .build()
            .map_err(|_| "client_build_error".into())
    }

    fn client(&self, identity: &Identity) -> Result<Client, String> {
        if self.input.variant == "client_per_fetch" {
            return self.build_client();
        }
        let mut pool = lock_or_recover(&self.pool);
        let prior = pool.len();
        pool.retain(|p| {
            p.created_at.elapsed() < Duration::from_millis(self.input.pool_lifetime_ms)
        });
        self.pool_evictions
            .fetch_add(prior - pool.len(), Ordering::SeqCst);
        if let Some(index) = pool.iter().position(|p| &p.identity == identity)
            && let Some(entry) = pool.remove(index)
        {
            let client = entry.client.clone();
            pool.push_back(entry);
            return Ok(client);
        }
        let client = self.build_client()?;
        if pool.len() == self.input.max_pool_entries {
            pool.pop_front();
            self.pool_evictions.fetch_add(1, Ordering::SeqCst);
        }
        pool.push_back(PooledClient {
            identity: identity.clone(),
            client: client.clone(),
            created_at: Instant::now(),
        });
        Ok(client)
    }

    fn cached(&self, key: &ContentKey) -> Option<(Content, Duration)> {
        let mut cache = lock_or_recover(&self.cache);
        let index = cache.iter().position(|entry| &entry.key == key)?;
        let entry = cache.remove(index)?;
        let result = (entry.body.clone(), entry.stored_at.elapsed());
        cache.push_back(entry);
        Some(result)
    }

    fn store(&self, key: ContentKey, body: Content) {
        let mut cache = lock_or_recover(&self.cache);
        cache.retain(|entry| entry.key != key);
        if cache.len() == self.input.max_cache_entries {
            cache.pop_front();
        }
        cache.push_back(StoredBody {
            key,
            body,
            stored_at: Instant::now(),
        });
    }

    async fn run_cpu<R, F>(
        &self,
        task_id: String,
        phase: &'static str,
        input_bytes: usize,
        origin: Option<Arc<ActivePermit>>,
        job: F,
    ) -> Result<R, String>
    where
        R: Send + 'static,
        F: FnOnce() -> Result<(R, usize), String> + Send + 'static,
    {
        let queue_start = ns(self.start);
        let permit = Arc::clone(&self.cpu)
            .acquire_owned()
            .await
            .map_err(|_| "cpu_closed")?;
        let permit = ActivePermit::new(permit, Arc::clone(&self.active_cpu), &self.peak_cpu);
        let start = self.start;
        let traces = Arc::clone(&self.cpu_traces);
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let worker = tokio::task::spawn_blocking(move || {
            let _cpu_permit = permit;
            let _origin_permit = origin;
            let execution_start = ns(start);
            let result = job();
            let execution_end = ns(start);
            lock_or_recover(&traces).push(json!({"task_id":task_id,"phase":phase,
                "queue_start_ns":queue_start,"execution_start_ns":execution_start,"execution_end_ns":execution_end,
                "input_bytes":input_bytes,"output_bytes":result.as_ref().map(|(_,bytes)| *bytes).unwrap_or(0),
                "outcome":if result.is_ok() {"completed"} else {"error"}}));
            result.map(|(value, _)| value)
        });
        let supervisor = tokio::spawn(async move {
            let _ = sender.send(worker.await);
        });
        lock_or_recover(&self.workers).push(supervisor);
        receiver
            .await
            .map_err(|_| "cpu_supervisor_failed")?
            .map_err(|_| "cpu_worker_panicked")?
    }

    async fn fetch(&self, request: &Arrival, key: &ContentKey) -> Result<Content, String> {
        self.authorize(request)?;
        let id = self.source_leaders.fetch_add(1, Ordering::SeqCst);
        let old = if request.cache_mode == "bypass" {
            None
        } else {
            self.cached(key)
        };
        if request.cache_mode == "fresh"
            && let Some((ref content, age)) = old
            && age < Duration::from_millis(self.input.fresh_for_ms)
        {
            let mut content = content.clone();
            content.cache_state = "fresh_hit".into();
            content.origin_id = None;
            self.cache_hits.fetch_add(1, Ordering::SeqCst);
            self.authorize(request)?;
            return Ok(content);
        }
        let mut trace = TraceGuard {
            trace: OriginTrace {
                attempt_id: id,
                attempted: false,
                task_id: request.task_id.clone(),
                tenant: request.tenant.clone(),
                epoch: request.epoch,
                source: request.source.clone(),
                queue_start_ns: ns(self.start),
                service_start_ns: None,
                headers_ns: None,
                terminal_ns: 0,
                outcome: "cancelled_before_origin".into(),
                peer: None,
                peer_verified: false,
                status: None,
                bytes_received: 0,
            },
            traces: Arc::clone(&self.traces),
            start: self.start,
            recorded: false,
        };
        let permit = if self.input.queue_mode == "reject" {
            Arc::clone(&self.origins)
                .try_acquire_owned()
                .map_err(|_| "origin_busy")
        } else {
            Arc::clone(&self.origins)
                .acquire_owned()
                .await
                .map_err(|_| "origin_closed")
        };
        let permit = match permit {
            Ok(permit) => permit,
            Err(error) => {
                trace.row().outcome = error.into();
                return Err(error.into());
            }
        };
        let permit = Arc::new(ActivePermit::new(
            permit,
            Arc::clone(&self.active_origins),
            &self.peak_origins,
        ));
        self.authorize(request)?;
        trace.row().service_start_ns = Some(ns(self.start));
        trace.row().outcome = "cancelled_during_transport".into();
        let result = self
            .fetch_transport(request, key, old, id, &mut trace, permit)
            .await;
        trace.row().outcome = match &result {
            Ok(_) => "completed".into(),
            Err(error) => error.clone(),
        };
        result
    }

    async fn fetch_transport(
        &self,
        request: &Arrival,
        key: &ContentKey,
        old: Option<(Content, Duration)>,
        id: usize,
        trace: &mut TraceGuard,
        permit: Arc<ActivePermit>,
    ) -> Result<Content, String> {
        let client = self.client(&key.identity)?;
        self.physical_attempts.fetch_add(1, Ordering::SeqCst);
        trace.row().attempted = true;
        let url = format!(
            "https://{}:{}/{}",
            LAB_HOST,
            self.address.port(),
            request.source
        );
        let mut operation = client
            .get(url)
            .header(header::ACCEPT_ENCODING, "identity")
            .header("x-lab-tenant", &request.tenant)
            .header("x-lab-epoch", request.epoch.to_string())
            .header("x-lab-attempt", id.to_string());
        if let Some((ref previous, _)) = old {
            operation = operation.header(header::IF_NONE_MATCH, &previous.etag);
        }
        let response = operation.send().await.map_err(|error| {
            if error.is_timeout() {
                "transport_timeout"
            } else {
                "transport_error"
            }
            .to_string()
        })?;
        trace.row().headers_ns = Some(ns(self.start));
        let peer = response.remote_addr();
        trace.row().peer = peer.map(|p| p.to_string());
        if peer != Some(self.address) {
            return Err("peer_mismatch".into());
        }
        if response
            .extensions()
            .get::<TlsInfo>()
            .and_then(TlsInfo::peer_certificate)
            != Some(self.peer_der.as_slice())
        {
            return Err("tls_peer_certificate_mismatch".into());
        }
        trace.row().peer_verified = true;
        let status = response.status().as_u16();
        trace.row().status = Some(status);
        if status == 200
            && response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|h| h.to_str().ok())
                .is_none_or(|value| {
                    !value
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case("text/html")
                })
        {
            return Err("unsupported_media_type".into());
        }
        if response
            .headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|h| h.to_str().ok())
            .is_some_and(|h| !h.eq_ignore_ascii_case("identity"))
        {
            return Err("unsupported_encoding".into());
        }
        if response
            .content_length()
            .is_some_and(|n| n > key.identity.max_body_bytes as u64)
        {
            return Err("too_large".into());
        }
        let etag = response
            .headers()
            .get(header::ETAG)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(part) = stream.next().await {
            let part = part.map_err(|_| "body_error")?;
            if part.len() > key.identity.max_body_bytes.saturating_sub(bytes.len()) {
                return Err("too_large".into());
            }
            bytes.extend_from_slice(&part);
            trace.row().bytes_received = bytes.len();
        }
        self.authorize(request)?;
        let content = if status == 304 {
            let (mut previous, _) = old.ok_or("orphan_304")?;
            if !bytes.is_empty() || etag.is_empty() || previous.etag != etag {
                return Err("invalid_304".into());
            }
            previous.status = 304;
            previous.origin_id = Some(id);
            previous.cache_state = "revalidated".into();
            previous
        } else if status == 200 {
            let body = String::from_utf8(bytes).map_err(|_| "invalid_utf8")?;
            let html = body.clone();
            let page_url = Url::parse(&format!("https://{LAB_HOST}/{}", request.source))
                .map_err(|_| "logical_url")?;
            let max_bytes = key.identity.max_body_bytes;
            let page = self
                .run_cpu(
                    request.task_id.clone(),
                    "parse_projection",
                    html.len(),
                    Some(permit),
                    move || {
                        let page = projection::parse_html_with_limits(
                            &html,
                            &page_url,
                            projection::ParseLimits {
                                max_html_bytes: max_bytes,
                                max_text_bytes: max_bytes,
                                max_nodes: 10000,
                                max_parser_nodes: 10000,
                                max_words_per_chunk: 1000,
                                max_link_bytes: max_bytes,
                                ..projection::ParseLimits::default()
                            },
                        )
                        .map_err(|_| "parse_error".to_string())?;
                        let output_bytes = page.chunks.iter().map(|chunk| chunk.text.len()).sum();
                        Ok((Arc::new(page), output_bytes))
                    },
                )
                .await?;
            Content {
                body,
                page,
                etag,
                status,
                origin_id: Some(id),
                peer_verified: true,
                cache_state: "origin_200".into(),
            }
        } else {
            return Err(format!("http_{status}"));
        };
        self.authorize(request)?;
        if request.cache_mode != "bypass" && !content.etag.is_empty() {
            self.store(key.clone(), content.clone());
        }
        Ok(content)
    }

    async fn source(&self, request: &Arrival, key: FlightKey) -> Result<Arc<Content>, String> {
        if self.input.source_singleflight {
            self.sources
                .call(key.clone(), || self.fetch(request, &key.content))
                .await
                .map_err(flight_error)
        } else {
            self.fetch(request, &key.content).await.map(Arc::new)
        }
    }

    async fn render(
        &self,
        request: &Arrival,
        source_key: FlightKey,
    ) -> Result<Representation, String> {
        self.representation_leaders.fetch_add(1, Ordering::SeqCst);
        let content = self.source(request, source_key).await?;
        self.authorize(request)?;
        let page = Arc::clone(&content.page);
        let query = request.query.clone();
        let page_url = Url::parse(&format!("https://{LAB_HOST}/{}", request.source))
            .map_err(|_| "logical_url")?;
        let text = self
            .run_cpu(
                request.task_id.clone(),
                "rank_export_aae",
                content.body.len(),
                None,
                move || {
                    let output = aae::export_jsonl_with_limit(
                        &page,
                        &page_url,
                        0,
                        Some(&query),
                        6,
                        256 * 1024,
                    )
                    .map_err(|_| "aae_export_error".to_string())?;
                    let bytes = output.len();
                    Ok((output, bytes))
                },
            )
            .await?;
        Ok(Representation {
            text,
            content: (*content).clone(),
        })
    }

    async fn retrieve(&self, request: &Arrival) -> Result<Arc<Representation>, String> {
        self.authorize(request)?;
        let key = FlightKey {
            content: ContentKey {
                identity: self.identity(request),
                source: request.source.clone(),
            },
            cache_mode: request.cache_mode.clone(),
        };
        let result = if self.input.representation_singleflight {
            self.representations
                .call(
                    RepresentationKey {
                        source: key.clone(),
                        query: request.query.clone(),
                    },
                    || self.render(request, key),
                )
                .await
                .map_err(flight_error)
        } else {
            self.render(request, key).await.map(Arc::new)
        };
        self.authorize(request)?;
        result
    }
}

fn flight_error(error: FlightError<String>) -> String {
    match error {
        FlightError::Fetch(error) => (*error).clone(),
        FlightError::Cancelled => "shared_cancelled".into(),
    }
}

#[derive(Serialize)]
struct Row {
    task_id: String,
    scheduled_ns: u64,
    input_at_us: u64,
    offered_ns: u64,
    accepted_ns: Option<u64>,
    terminal_ns: u64,
    latency_ns: u64,
    outcome: String,
    body: Option<String>,
    representation: Option<String>,
    source_status: Option<u16>,
    origin_id: Option<usize>,
    cache_state: Option<String>,
    peer_verified: bool,
}

impl Row {
    fn control_offer(service: &Service, request: &Arrival) -> Self {
        let now = ns(service.start);
        Self {
            task_id: request.task_id.clone(),
            scheduled_ns: now,
            input_at_us: request.at_us,
            offered_ns: now,
            accepted_ns: None,
            terminal_ns: 0,
            latency_ns: 0,
            outcome: String::new(),
            body: None,
            representation: None,
            source_status: None,
            origin_id: None,
            cache_state: None,
            peer_verified: false,
        }
    }

    fn control_finish(&mut self, service: &Service, result: Result<Arc<Representation>, String>) {
        match result {
            Ok(result) => {
                self.outcome = "completed".into();
                self.body = Some(result.content.body.clone());
                self.representation = Some(result.text.clone());
                self.source_status = Some(result.content.status);
                self.origin_id = result.content.origin_id;
                self.cache_state = Some(result.content.cache_state.clone());
                self.peer_verified = result.content.peer_verified;
            }
            Err(error) => self.outcome = error,
        }
        self.terminal_ns = ns(service.start);
        self.latency_ns = self.terminal_ns.saturating_sub(self.scheduled_ns);
    }
}

async fn control_request(
    service: &Service,
    request: &Arrival,
    row: &mut Row,
) -> Result<Arc<Representation>, String> {
    let permit = Arc::clone(&service.pending)
        .try_acquire_owned()
        .map_err(|_| "pending_rejected")?;
    let _permit = ActivePermit::new(
        permit,
        Arc::clone(&service.active_pending),
        &service.peak_pending,
    );
    row.accepted_ns = Some(ns(service.start));
    service.retrieve(request).await
}

async fn controlled_cancellation(service: &Service) -> Result<(Vec<Row>, Value), String> {
    let requests = &service.input.arrivals;
    let leader_cancel = service.input.mode == "cancel_leader";
    if requests.len() != if leader_cancel { 3 } else { 2 }
        || requests.iter().any(|r| {
            r.at_us != 0
                || r.cancel_after_us.is_some()
                || r.cache_mode != "bypass"
                || r.source != requests[0].source
                || service.identity(r) != service.identity(&requests[0])
        })
        || requests[0].query == requests[1].query
    {
        return Err("cancellation control requires one partition/source, distinct queries and explicit dependent steps".into());
    }
    let mut leader_row = Row::control_offer(service, &requests[0]);
    let mut leader = Box::pin(control_request(service, &requests[0], &mut leader_row));
    let leader_pending = futures_util::poll!(&mut leader).is_pending();
    if !leader_pending {
        return Err("leader did not enter a pending real retrieval".into());
    }
    let mut follower_row = Row::control_offer(service, &requests[1]);
    let mut follower = Box::pin(control_request(service, &requests[1], &mut follower_row));
    let follower_pending = futures_util::poll!(&mut follower).is_pending();
    if !follower_pending {
        return Err("follower did not enter a pending real retrieval".into());
    }
    let control = json!({"leader_polled_pending": leader_pending, "follower_polled_pending": follower_pending,
        "source_leaders_before_cancel": service.source_leaders.load(Ordering::SeqCst),
        "cancel_at_ns": ns(service.start),
        "scope": "Manually polled actual retrieval futures; cancellation follows follower subscription. TLS need not have completed before cancellation; not an offered-load or latency experiment."});
    let bound = Duration::from_millis(service.input.deadline_ms);
    if leader_cancel {
        drop(leader);
        leader_row.control_finish(service, Err("cancelled".into()));
        let result = tokio::time::timeout(bound, follower)
            .await
            .map_err(|_| "controlled follower timed out")?;
        follower_row.control_finish(service, result);
    } else {
        drop(follower);
        follower_row.control_finish(service, Err("cancelled".into()));
        let result = tokio::time::timeout(bound, leader)
            .await
            .map_err(|_| "controlled leader timed out")?;
        leader_row.control_finish(service, result);
    }
    let mut rows = vec![leader_row, follower_row];
    if leader_cancel {
        let mut row = Row::control_offer(service, &requests[2]);
        let result = tokio::time::timeout(bound, control_request(service, &requests[2], &mut row))
            .await
            .map_err(|_| "controlled recovery timed out")?;
        row.control_finish(service, result);
        rows.push(row);
    }
    Ok((rows, control))
}

async fn arrive(service: Arc<Service>, request: Arrival, input_at_us: u64) -> Row {
    let scheduled = service.start + Duration::from_micros(request.at_us);
    tokio::time::sleep_until(scheduled).await;
    let mut row = Row {
        task_id: request.task_id.clone(),
        scheduled_ns: request.at_us * 1000,
        input_at_us,
        offered_ns: ns(service.start),
        accepted_ns: None,
        terminal_ns: 0,
        latency_ns: 0,
        outcome: String::new(),
        body: None,
        representation: None,
        source_status: None,
        origin_id: None,
        cache_state: None,
        peer_verified: false,
    };
    if request.revoke_before {
        lock_or_recover(&service.revoked).insert((request.tenant.clone(), request.epoch));
    }
    if let Err(error) = service.authorize(&request) {
        row.outcome = error;
    } else if let Ok(permit) = Arc::clone(&service.pending).try_acquire_owned() {
        let _permit = ActivePermit::new(
            permit,
            Arc::clone(&service.active_pending),
            &service.peak_pending,
        );
        row.accepted_ns = Some(ns(service.start));
        let deadline = scheduled + Duration::from_millis(service.input.deadline_ms);
        let cancel = request
            .cancel_after_us
            .map(|n| scheduled + Duration::from_micros(n));
        let terminal = cancel.map_or(deadline, |at| at.min(deadline));
        match tokio::time::timeout_at(terminal, service.retrieve(&request)).await {
            Ok(Ok(result)) => {
                row.outcome = "completed".into();
                row.body = Some(result.content.body.clone());
                row.representation = Some(result.text.clone());
                row.source_status = Some(result.content.status);
                row.origin_id = result.content.origin_id;
                row.cache_state = Some(result.content.cache_state.clone());
                row.peer_verified = result.content.peer_verified;
            }
            Ok(Err(error)) => row.outcome = error,
            Err(_) => {
                row.outcome = if cancel.is_some_and(|at| at < deadline) {
                    "cancelled"
                } else {
                    "timed_out"
                }
                .into()
            }
        }
    } else {
        row.outcome = "pending_rejected".into();
    }
    row.terminal_ns = ns(service.start);
    row.latency_ns = row.terminal_ns.saturating_sub(row.scheduled_ns);
    row
}

fn limits() -> Value {
    json!({"boundary": "research-only loopback TLS + actual core SingleFlight; production Engine success is not exercised",
        "transport": "locked reqwest HTTP/1.1, exact lab CA roots, hostname verification, exact leaf DER and socket peer pin; no redirects or inherited proxy",
        "not_verified": ["production permitted-public-DNS/TLS integration and egress containment", "authoritative DNS TTL", "HTTP/2 or HTTP/3", "production authorization service and robots", "production Engine success/cache integration", "deployment topology or distributed load", "long-run RSS/allocator stability and hard response-header cap", "result authenticity against project-controlled OS authority"],
        "representation": "actual core bounded HTML parse/Projection and ranked AAE/1 export; fixture observed_at_ms=0 and stable logical source URL; production Engine success integration remains unverified",
        "resource_caps": {"arrivals": 256, "offered_horizon_us": 30000000, "deadline_ms": 10000,
            "pending": 256, "physical_origins": 16, "pool_entries": 16, "cache_entries": 16,
            "body_bytes_per_request": 16384, "input_bytes": MAX_INPUT_BYTES},
        "timing": "monotonic raw ns; load uses independent absolute arrivals; journey uses dependent steps with at_us as delay after previous completion; row latency starts at actual scheduled offer; traces separate origin queue/service and CPU parse/export",
        "claims": "No service p99, throughput winner, production readiness or performance adoption from these finite controls"})
}

async fn load(input: Input) -> Result<Value, String> {
    let setup = Instant::now();
    let service = Arc::new(Service::new(input)?);
    let setup_ns = ns(setup);
    let mut rows = Vec::new();
    let mut cancellation_control = Value::Null;
    if matches!(
        service.input.mode.as_str(),
        "cancel_leader" | "cancel_follower"
    ) {
        (rows, cancellation_control) = controlled_cancellation(&service).await?;
    } else if service.input.mode == "journey" {
        for request in &service.input.arrivals {
            let mut step = request.clone();
            step.at_us += ns(service.start).div_ceil(1000);
            rows.push(arrive(Arc::clone(&service), step, request.at_us).await);
        }
    } else {
        let mut tasks = Vec::new();
        for request in &service.input.arrivals {
            tasks.push(tokio::spawn(arrive(
                Arc::clone(&service),
                request.clone(),
                request.at_us,
            )));
        }
        for task in tasks {
            rows.push(task.await.map_err(|_| "arrival worker panicked")?);
        }
    }
    rows.sort_by(|a, b| a.task_id.cmp(&b.task_id));
    let all_terminal_ns = ns(service.start);
    let active_origins_when_callers_terminal = service.active_origins.load(Ordering::SeqCst);
    let active_cpu_when_callers_terminal = service.active_cpu.load(Ordering::SeqCst);
    let workers = std::mem::take(&mut *lock_or_recover(&service.workers));
    let worker_count = workers.len();
    for worker in workers {
        worker
            .await
            .map_err(|_| "CPU supervisor failed while draining")?;
    }
    let pool_entries_before_drop = lock_or_recover(&service.pool).len();
    let cache_entries_before_drop = lock_or_recover(&service.cache).len();
    lock_or_recover(&service.pool).clear();
    lock_or_recover(&service.cache).clear();
    let mut traces = std::mem::take(&mut *lock_or_recover(&service.traces));
    traces.sort_by_key(|trace| trace.attempt_id);
    let mut outcomes = serde_json::Map::new();
    for row in &rows {
        let value = outcomes.entry(row.outcome.clone()).or_insert(json!(0));
        let next = value.as_u64().unwrap_or(0) + 1;
        *value = json!(next);
    }
    let accepted = rows.iter().filter(|row| row.accepted_ns.is_some()).count();
    Ok(
        json!({"protocol": PROTOCOL, "mode": service.input.mode, "variant": service.input.variant,
        "queue_mode": service.input.queue_mode, "setup_ns": setup_ns, "all_terminal_ns": all_terminal_ns,
        "cancellation_control": cancellation_control,
        "cleanup_ns": ns(service.start).saturating_sub(all_terminal_ns), "capabilities": limits(),
        "revocations": service.input.revocations, "certificate_identity_blake3": service.certificate_identity,
        "counters": {"offered": rows.len(), "accepted": accepted,
            "completed": rows.iter().filter(|row| row.outcome == "completed").count(),
            "outcomes": outcomes, "origin_attempts": service.physical_attempts.load(Ordering::SeqCst),
            "source_leaders": service.source_leaders.load(Ordering::SeqCst),
            "representation_leaders": service.representation_leaders.load(Ordering::SeqCst),
            "client_builds": service.client_builds.load(Ordering::SeqCst),
            "authorization_checks": service.authorization_checks.load(Ordering::SeqCst),
            "cache_hits": service.cache_hits.load(Ordering::SeqCst),
            "pool_evictions": service.pool_evictions.load(Ordering::SeqCst),
            "peak_pending": service.peak_pending.load(Ordering::SeqCst),
            "peak_origins": service.peak_origins.load(Ordering::SeqCst),
            "peak_cpu": service.peak_cpu.load(Ordering::SeqCst),
            "active_origins_when_callers_terminal": active_origins_when_callers_terminal,
            "active_cpu_when_callers_terminal": active_cpu_when_callers_terminal,
            "actual_cpu_workers_joined": worker_count,
            "active_cpu_at_end": service.active_cpu.load(Ordering::SeqCst),
            "available_cpu_at_end": service.cpu.available_permits(),
            "active_pending_at_end": service.active_pending.load(Ordering::SeqCst),
            "active_origins_at_end": service.active_origins.load(Ordering::SeqCst),
            "available_pending_at_end": service.pending.available_permits(),
            "available_origin_at_end": service.origins.available_permits(),
            "pool_entries_before_drop": pool_entries_before_drop, "cache_entries_before_drop": cache_entries_before_drop,
            "pool_entries_after_drop": lock_or_recover(&service.pool).len(), "cache_entries_after_drop": lock_or_recover(&service.cache).len()},
        "rows": rows, "origin_attempts": traces,"cpu_traces":lock_or_recover(&service.cpu_traces).as_slice()}),
    )
}

async fn permit_control(worker_owns: bool) -> Result<Value, String> {
    let start = Instant::now();
    let semaphore = Arc::new(Semaphore::new(1));
    let permits = Arc::clone(&semaphore);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (handle_tx, handle_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
    let caller = tokio::spawn(async move {
        let Ok(acquired) = permits.acquire_owned().await else {
            return;
        };
        let permit = Arc::new(acquired);
        let worker_permit = if worker_owns {
            Some(Arc::clone(&permit))
        } else {
            None
        };
        let handle = tokio::task::spawn_blocking(move || {
            let _permit = worker_permit;
            let _ = started_tx.send(());
            release_rx.recv_timeout(Duration::from_secs(2)).is_ok()
        });
        let _ = handle_tx.send(handle);
        let _caller_permit = permit;
        std::future::pending::<()>().await;
    });
    let handle = handle_rx.await.map_err(|_| "missing blocking worker")?;
    started_rx.await.map_err(|_| "worker did not start")?;
    caller.abort();
    let _ = caller.await;
    let before_exit = semaphore.available_permits();
    release_tx.send(()).map_err(|_| "worker release failed")?;
    let released = handle.await.map_err(|_| "blocking worker panicked")?;
    Ok(
        json!({"worker_owns_permit": worker_owns, "available_before_worker_exit": before_exit,
        "available_after_worker_exit": semaphore.available_permits(), "actual_worker_joined": released,
        "retention_invariant": before_exit == 0, "duration_ns": ns(start)}),
    )
}

async fn contracts() -> Result<Value, String> {
    let mut checks = Vec::new();
    let mut policy = FetchPolicy::for_host("localhost");
    policy.request_timeout = Duration::from_secs(1);
    let localhost_url = Url::parse("https://localhost/").map_err(|e| e.to_string())?;
    let ip_literal_url = Url::parse("https://127.0.0.1/").map_err(|e| e.to_string())?;
    let non443_url = Url::parse("https://localhost:444/").map_err(|e| e.to_string())?;
    let invalid = fetch_https(&localhost_url, &policy, Some("bad\r\nvalidator")).await;
    checks.push(json!({"id":"production_invalid_validator_before_dns", "passed":matches!(invalid, Err(FetchError::InvalidValidator)),
        "observed":format!("{invalid:?}"), "boundary":"actual core fetch_https validation"}));
    let loopback = fetch_https(&localhost_url, &policy, None).await;
    checks.push(json!({"id":"production_loopback_denial", "passed":matches!(loopback, Err(FetchError::DeniedAddress)),
        "observed":format!("{loopback:?}"), "boundary":"actual core OS localhost resolution and address classification; no HTTPS connection allowed"}));
    let literal = fetch_https(&ip_literal_url, &FetchPolicy::for_host("127.0.0.1"), None).await;
    checks.push(json!({"id":"production_ip_literal_denial", "passed":matches!(literal, Err(FetchError::DeniedHost)), "observed":format!("{literal:?}")}));
    let port = fetch_https(&non443_url, &policy, None).await;
    checks.push(json!({"id":"production_non443_denial", "passed":matches!(port, Err(FetchError::InvalidUrl)), "observed":format!("{port:?}")}));
    let engine = Engine::with_pending_limit(1, 100, 0);
    let denied = engine
        .retrieve(
            RequestKey {
                url: "https://localhost/".into(),
                tenant_partition: "lab".into(),
                query: "q".into(),
            },
            policy,
        )
        .await;
    let overloaded = matches!(&denied, Err(FlightError::Fetch(error)) if matches!(**error, PipelineError::Overloaded));
    checks.push(json!({"id":"production_engine_zero_admission", "passed":overloaded, "observed":format!("{denied:?}"), "boundary":"actual core Engine::retrieve, zero pending permits"}));

    let flight = Arc::new(SingleFlight::<u32, u32, ()>::new());
    let clone = Arc::clone(&flight);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let leader = tokio::spawn(async move {
        clone
            .call(7, || async {
                let _ = started_tx.send(());
                std::future::pending::<Result<u32, ()>>().await
            })
            .await
    });
    started_rx.await.map_err(|_| "leader did not start")?;
    let mut follower = Box::pin(flight.call(7, || async { Ok(999) }));
    let follower_waited = futures_util::poll!(&mut follower).is_pending();
    leader.abort();
    let _ = leader.await;
    let cancelled = matches!(follower.await, Err(FlightError::Cancelled));
    let recovered = flight
        .call(7, || async { Ok(42) })
        .await
        .map(|value| *value)
        .ok();
    checks.push(json!({"id":"core_leader_cancel_wakes_follower_and_recovers", "passed":follower_waited && cancelled && recovered == Some(42),
        "follower_waited":follower_waited, "follower_cancelled":cancelled, "retry_value":recovered, "boundary":"actual core SingleFlight, deterministic leader start and follower poll"}));

    let clone = Arc::clone(&flight);
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let leader = tokio::spawn(async move {
        clone
            .call(8, || async {
                let _ = started_tx.send(());
                let _ = release_rx.await;
                Ok(73)
            })
            .await
    });
    started_rx
        .await
        .map_err(|_| "second leader did not start")?;
    let mut follower = Box::pin(flight.call(8, || async { Ok(999) }));
    let follower_waited = futures_util::poll!(&mut follower).is_pending();
    drop(follower);
    let _ = release_tx.send(());
    let leader_value = leader
        .await
        .map_err(|_| "leader join failure")?
        .map(|value| *value)
        .ok();
    checks.push(json!({"id":"core_follower_cancel_preserves_leader", "passed":follower_waited && leader_value == Some(73), "leader_value":leader_value}));
    let sequential = flight
        .call(8, || async { Ok(74) })
        .await
        .map(|value| *value)
        .ok();
    checks.push(json!({"id":"core_completed_flight_is_not_cache", "passed":sequential == Some(74), "sequential_value":sequential}));

    let correct = permit_control(true).await?;
    let wrong = permit_control(false).await?;
    let correct_ok = correct["retention_invariant"] == true
        && correct["actual_worker_joined"] == true
        && correct["available_after_worker_exit"] == 1;
    let wrong_rejected =
        wrong["retention_invariant"] == false && wrong["actual_worker_joined"] == true;
    checks.push(json!({"id":"blocking_worker_permit_and_negative_control", "passed":correct_ok && wrong_rejected,
        "correct":correct, "early_release_negative_control":wrong, "negative_control_rejected":wrong_rejected,
        "boundary":"actual Tokio blocking worker and awaited worker JoinHandle; research wrapper, not private Engine::run_blocking"}));
    let passed = checks.iter().all(|check| check["passed"] == true);
    Ok(
        json!({"protocol":PROTOCOL,"mode":"contracts","passed":passed,"checks":checks,"capabilities":limits()}),
    )
}

fn execute() -> Result<Value, String> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() == 5 && args[1].to_str() == Some("--v5-c7-engine-daemon") {
        let port = args[2]
            .to_str()
            .ok_or("invalid daemon port")?
            .parse::<u16>()
            .map_err(|e| format!("daemon port: {e}"))?;
        let origin_addr = args[3].to_str().ok_or("invalid origin_addr")?;
        let ca_pem_path = args[4].to_str().ok_or("invalid ca_pem_path")?;
        v5_suites::run_c7_persistent_engine_daemon(port, origin_addr, ca_pem_path)?;
        return Ok(json!({"protocol": v5_suites::V5_PROTOCOL, "daemon_stopped": true}));
    }
    if args.len() != 2 {
        return Err("usage: service_probe <input.json>".into());
    }
    let raw_bytes = read_small(&args[1], MAX_INPUT_BYTES)?;
    if let Ok(peek) = serde_json::from_slice::<Value>(&raw_bytes)
        && peek.get("protocol").and_then(Value::as_str) == Some(v5_suites::V5_PROTOCOL)
    {
        return v5_suites::execute_v5(&raw_bytes);
    }
    let input: Input =
        serde_json::from_slice(&raw_bytes).map_err(|e| format!("input JSON rejected: {e}"))?;
    validate(&input)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()
        .map_err(|_| "runtime creation failed")?;
    runtime.block_on(async move {
        let result = tokio::time::timeout(Duration::from_secs(45), async {
            if input.mode == "contracts" {
                contracts().await
            } else {
                load(input).await
            }
        })
        .await;
        result.map_err(|_| "probe wall deadline exceeded".to_string())?
    })
}

fn main() {
    match execute() {
        Ok(result) => {
            let failed = result.get("passed").is_some_and(|value| value == false);
            let output = match serde_json::to_string(&result) {
                Ok(s) => s,
                Err(error) => {
                    println!(
                        "{}",
                        json!({"protocol":PROTOCOL,"mode":"error","error":format!("JSON result serialization failed: {error}")})
                    );
                    std::process::exit(1);
                }
            };
            if output.len() > 4 * 1024 * 1024 {
                println!(
                    "{}",
                    json!({"protocol":PROTOCOL,"mode":"error","error":"result byte cap exceeded; no partial task result accepted"})
                );
                std::process::exit(2);
            }
            println!("{output}");
            if failed {
                std::process::exit(1);
            }
        }
        Err(error) => {
            println!(
                "{}",
                json!({"protocol":PROTOCOL,"mode":"error","error":error,"capabilities":limits()})
            );
            std::process::exit(2);
        }
    }
}

mod v5_suites {
    use super::lock_or_recover;
    use athena_core_v2::{
        aae::{self, LinkMode},
        bandit::{
            CusumDetector, EmpiricalBayesProxyPool, FetchOutcomeKind, ProxyEndpointConfig,
            ProxyPoolRouter, RoutingAlgorithm, SoftBlockDetector, Tier,
        },
        ip_policy::{is_public_candidate, public_ipv4, public_ipv6},
        network::{
            BoundedOutputBuf, ContentEncodingMode, FetchError, FetchPolicy,
            decode_content_encoding, detect_soft_block, detect_soft_block_with_headers,
            fetch_https,
        },
        orchestrator::{
            CacheConfig, CacheStats, Engine, EngineConfig, PipelineError, RequestKey,
            RetrieveOptions, projection_retained_bytes,
        },
        projection::{self, BoilerplatePolicy, ParseLimits, Projection},
        rank::{self, PreparedRank},
        singleflight::{FlightError, SingleFlight},
    };
    use rand_distr::{Beta, Distribution};
    use reqwest::{Certificate, Client};
    use serde::Deserialize;
    use serde_json::{Value, json};
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::hash::{DefaultHasher, Hash, Hasher};
    use std::net::{IpAddr, SocketAddr};
    use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, Instant as StdInstant};
    use tokio::sync::{Notify, Semaphore};
    use url::Url;

    pub const V5_PROTOCOL: &str = "athena-cloud-suites-v5/1";

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct V5Input {
        protocol: String,
        suite: String,
        #[serde(default)]
        origin_addr: Option<String>,
        #[serde(default)]
        ca_pem_path: Option<String>,
        #[serde(default)]
        params: Value,
    }

    fn mulhilo32(a: u32, b: u32) -> (u32, u32) {
        let prod = u64::from(a) * u64::from(b);
        (prod as u32, (prod >> 32) as u32)
    }

    pub fn philox_4x32_10(mut ctr: [u32; 4], mut key: [u32; 2]) -> [u32; 4] {
        const M0: u32 = 0xD251_1F53;
        const M1: u32 = 0xCD9E_8D57;
        const W0: u32 = 0x9E37_79B9;
        const W1: u32 = 0xBB67_AE85;
        for _ in 0..10 {
            let (lo0, hi0) = mulhilo32(M0, ctr[0]);
            let (lo1, hi1) = mulhilo32(M1, ctr[2]);
            ctr = [hi1 ^ ctr[1] ^ key[0], lo1, hi0 ^ ctr[3] ^ key[1], lo0];
            key[0] = key[0].wrapping_add(W0);
            key[1] = key[1].wrapping_add(W1);
        }
        ctr
    }

    fn philox_uniform_open01(seed: u64, stream: u32, index: u64) -> f64 {
        let out = philox_4x32_10(
            [index as u32, (index >> 32) as u32, stream, 0xA74E_5A05],
            [seed as u32, (seed >> 32) as u32],
        );
        let u53 = ((u64::from(out[0]) << 21) | (u64::from(out[1]) >> 11)).max(1);
        (u53 as f64) * (1.0 / ((1u64 << 53) as f64 + 1.0))
    }

    struct PhiloxRng {
        key: [u32; 2],
        counter: u64,
        buf: [u32; 4],
        idx: usize,
    }

    impl PhiloxRng {
        fn new(seed: u64, salt: u64) -> Self {
            let mixed = seed ^ salt.rotate_left(17) ^ 0x9E37_79B9_7F4A_7C15;
            Self {
                key: [mixed as u32, (mixed >> 32) as u32],
                counter: 0,
                buf: [0; 4],
                idx: 4,
            }
        }
    }

    impl rand::RngCore for PhiloxRng {
        fn next_u32(&mut self) -> u32 {
            if self.idx >= 4 {
                self.buf = philox_4x32_10(
                    [
                        self.counter as u32,
                        (self.counter >> 32) as u32,
                        0x504F_4C31,
                        0xC600_2026,
                    ],
                    self.key,
                );
                self.counter = self.counter.wrapping_add(1);
                self.idx = 0;
            }
            let val = self.buf[self.idx];
            self.idx += 1;
            val
        }

        fn next_u64(&mut self) -> u64 {
            (u64::from(self.next_u32()) << 32) | u64::from(self.next_u32())
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(4) {
                let bytes = self.next_u32().to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
        }
    }

    fn quantile_sorted_ns(sorted: &[u64], q: f64) -> u64 {
        if sorted.is_empty() {
            return 0;
        }
        let idx = ((sorted.len() - 1) as f64 * q).round() as usize;
        sorted[idx.min(sorted.len() - 1)]
    }

    fn generate_poisson_arrivals_ns(seed: u64, count: usize, rate_hz: f64) -> Vec<u64> {
        let mut out = Vec::with_capacity(count);
        let mut t_s = 0.0f64;
        for i in 0..count {
            let u = philox_uniform_open01(seed, 1, i as u64);
            t_s += -u.ln() / rate_hz;
            out.push((t_s * 1e9) as u64);
        }
        out
    }

    const HAWKES_STATIONARY_BURN_IN: usize = 4_096;

    pub(crate) fn generate_hawkes_arrivals_with_burn_in(
        seed: u64,
        count: usize,
        mu_hz: f64,
        alpha_hz: f64,
        beta_hz: f64,
    ) -> (Vec<u64>, usize) {
        if count == 0 {
            return (Vec::new(), HAWKES_STATIONARY_BURN_IN);
        }
        let mut out = Vec::with_capacity(count);
        let mut r_intensity = 0.0f64;
        let mut draw_idx = 0u64;
        let mut burned_in = 0usize;
        let relax_s = (64.0 / (beta_hz - alpha_hz).max(1.0)).max(1.0);
        let mut horizon_s = relax_s;
        let mut t_burn = 0.0f64;
        loop {
            let lambda_bar = mu_hz + alpha_hz * r_intensity;
            let u1 = philox_uniform_open01(seed, 2, draw_idx);
            draw_idx += 1;
            let dt = -u1.ln() / lambda_bar;
            if t_burn + dt >= horizon_s {
                if burned_in >= HAWKES_STATIONARY_BURN_IN {
                    let rem = horizon_s - t_burn;
                    r_intensity *= (-beta_hz * rem).exp();
                    break;
                }
                horizon_s += relax_s;
            }
            t_burn += dt;
            r_intensity *= (-beta_hz * dt).exp();
            let lambda_next = mu_hz + alpha_hz * r_intensity;
            let u2 = philox_uniform_open01(seed, 3, draw_idx);
            draw_idx += 1;
            if u2 * lambda_bar <= lambda_next {
                r_intensity += 1.0;
                burned_in += 1;
            }
        }
        let mut t_s = 0.0f64;
        while out.len() < count {
            let lambda_bar = mu_hz + alpha_hz * r_intensity;
            let u1 = philox_uniform_open01(seed, 2, draw_idx);
            draw_idx += 1;
            let dt = -u1.ln() / lambda_bar;
            t_s += dt;
            r_intensity *= (-beta_hz * dt).exp();
            let lambda_next = mu_hz + alpha_hz * r_intensity;
            let u2 = philox_uniform_open01(seed, 3, draw_idx);
            draw_idx += 1;
            if u2 * lambda_bar <= lambda_next {
                out.push((t_s * 1e9) as u64);
                r_intensity += 1.0;
            }
        }
        (out, burned_in)
    }

    fn fano_dispersion(arrivals_ns: &[u64], window_ns: u64) -> f64 {
        if arrivals_ns.len() < 4 || window_ns == 0 {
            return 1.0;
        }
        let max_t = *arrivals_ns.last().unwrap_or(&0);
        if max_t == 0 {
            return 1.0;
        }
        let eff_window_ns = if max_t >= window_ns.saturating_mul(8) {
            window_ns
        } else {
            (max_t / 16).max(1)
        };
        let full_bins = ((max_t / eff_window_ns) as usize).clamp(2, 32_768);
        let cutoff_ns = (full_bins as u64).saturating_mul(eff_window_ns);
        let mut counts = vec![0u32; full_bins];
        for &t in arrivals_ns {
            if t >= cutoff_ns {
                break;
            }
            let b = (t / eff_window_ns) as usize;
            if b < full_bins {
                counts[b] += 1;
            }
        }
        let n = counts.len() as f64;
        let mean = counts.iter().map(|&c| f64::from(c)).sum::<f64>() / n;
        if mean <= 1e-9 {
            return 1.0;
        }
        let var = counts
            .iter()
            .map(|&c| {
                let d = f64::from(c) - mean;
                d * d
            })
            .sum::<f64>()
            / (n - 1.0);
        var / mean
    }

    #[derive(Debug, Clone, Hash, PartialEq, Eq)]
    struct MirrorPolicyKey {
        id: String,
        allowed_hosts: Vec<String>,
        max_body_bytes: usize,
        max_dns_answers: usize,
        connect_timeout: Duration,
        request_timeout: Duration,
    }

    impl From<&FetchPolicy> for MirrorPolicyKey {
        fn from(policy: &FetchPolicy) -> Self {
            let mut allowed_hosts: Vec<_> = policy.allowed_hosts.iter().cloned().collect();
            allowed_hosts.sort_unstable();
            Self {
                id: policy.policy_id.clone(),
                allowed_hosts,
                max_body_bytes: policy.max_body_bytes,
                max_dns_answers: policy.max_dns_answers,
                connect_timeout: policy.connect_timeout,
                request_timeout: policy.request_timeout,
            }
        }
    }

    #[derive(Debug, Clone, Hash, PartialEq, Eq)]
    struct MirrorSourceKey {
        url: String,
        tenant_partition: String,
        policy: Arc<MirrorPolicyKey>,
    }

    struct MirrorSourceContent {
        page: Arc<Projection>,
        prepared_rank: Arc<OnceLock<PreparedRank>>,
        query_evaluations: Arc<AtomicUsize>,
        etag: Option<String>,
        links_extracted: bool,
        status: u16,
        bytes_downloaded: usize,
        observed_at_ms: u64,
        approx_bytes: usize,
    }

    impl MirrorSourceContent {
        fn cached_hit(&self) -> Self {
            Self {
                page: Arc::clone(&self.page),
                prepared_rank: Arc::clone(&self.prepared_rank),
                query_evaluations: Arc::clone(&self.query_evaluations),
                etag: self.etag.clone(),
                links_extracted: self.links_extracted,
                status: self.status,
                bytes_downloaded: 0,
                observed_at_ms: self.observed_at_ms,
                approx_bytes: self.approx_bytes,
            }
        }
    }

    const MIRROR_SHARDS: usize = 16;

    struct MirrorCachedEntry {
        key: MirrorSourceKey,
        content: Arc<MirrorSourceContent>,
        cached_at: StdInstant,
        last_accessed: StdInstant,
    }

    struct MirrorSourceCache {
        config: CacheConfig,
        capacity_mu: Mutex<()>,
        shards: [Mutex<Vec<MirrorCachedEntry>>; MIRROR_SHARDS],
        hits: AtomicUsize,
        revalidated_304: AtomicUsize,
        misses: AtomicUsize,
        entries: AtomicUsize,
        retained_bytes: AtomicUsize,
    }

    impl MirrorSourceCache {
        fn new(config: CacheConfig) -> Self {
            Self {
                config,
                capacity_mu: Mutex::new(()),
                shards: std::array::from_fn(|_| Mutex::new(Vec::new())),
                hits: AtomicUsize::new(0),
                revalidated_304: AtomicUsize::new(0),
                misses: AtomicUsize::new(0),
                entries: AtomicUsize::new(0),
                retained_bytes: AtomicUsize::new(0),
            }
        }

        fn shard_index(key: &MirrorSourceKey) -> usize {
            let mut hasher = DefaultHasher::new();
            key.hash(&mut hasher);
            (hasher.finish() as usize) & (MIRROR_SHARDS - 1)
        }

        fn is_enabled(&self) -> bool {
            self.config.max_entries > 0 && self.config.max_bytes > 0
        }

        fn shard_lengths(&self) -> [usize; MIRROR_SHARDS] {
            std::array::from_fn(|idx| self.shards[idx].lock().map(|g| g.len()).unwrap_or(0))
        }

        fn lookup(
            &self,
            key: &MirrorSourceKey,
            need_links: bool,
        ) -> (
            Option<Arc<MirrorSourceContent>>,
            Option<Arc<MirrorSourceContent>>,
        ) {
            if !self.is_enabled() {
                return (None, None);
            }
            let now = StdInstant::now();
            let shard_idx = Self::shard_index(key);
            let Ok(mut guard) = self.shards[shard_idx].lock() else {
                return (None, None);
            };
            if let Some(pos) = guard.iter().position(|e| &e.key == key) {
                if need_links && !guard[pos].content.links_extracted {
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    return (None, None);
                }
                let is_fresh = !self.config.ttl.is_zero()
                    && now.duration_since(guard[pos].cached_at) < self.config.ttl;
                if is_fresh {
                    let mut entry = guard.remove(pos);
                    entry.last_accessed = now;
                    let content = Arc::clone(&entry.content);
                    guard.push(entry);
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return (Some(Arc::new(content.cached_hit())), None);
                }
                return (None, Some(Arc::clone(&guard[pos].content)));
            }
            self.misses.fetch_add(1, Ordering::Relaxed);
            (None, None)
        }

        fn record_revalidated(
            &self,
            key: &MirrorSourceKey,
            updated_etag: Option<String>,
        ) -> Option<Arc<MirrorSourceContent>> {
            if !self.is_enabled() {
                return None;
            }
            let now = StdInstant::now();
            let shard_idx = Self::shard_index(key);
            let Ok(mut guard) = self.shards[shard_idx].lock() else {
                return None;
            };
            if let Some(pos) = guard.iter().position(|e| &e.key == key) {
                let mut entry = guard.remove(pos);
                let mut hit = entry.content.cached_hit();
                if updated_etag.is_some() {
                    hit.etag = updated_etag;
                }
                let refreshed = Arc::new(hit);
                entry.content = Arc::clone(&refreshed);
                entry.cached_at = now;
                entry.last_accessed = now;
                guard.push(entry);
                self.revalidated_304.fetch_add(1, Ordering::Relaxed);
                return Some(refreshed);
            }
            None
        }

        fn evict_oldest_across_shards_locked(&self) -> bool {
            let mut best: Option<(usize, StdInstant)> = None;
            for (idx, shard) in self.shards.iter().enumerate() {
                if let Ok(guard) = shard.lock() {
                    for entry in guard.iter() {
                        if best.is_none_or(|(_, best_time)| entry.last_accessed < best_time) {
                            best = Some((idx, entry.last_accessed));
                        }
                    }
                }
            }
            if let Some((best_idx, _)) = best
                && let Ok(mut guard) = self.shards[best_idx].lock()
                && !guard.is_empty()
            {
                let pos = guard
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, e)| e.last_accessed)
                    .map(|(i, _)| i)
                    .unwrap_or(0);
                let evicted = guard.remove(pos);
                self.entries.fetch_sub(1, Ordering::Relaxed);
                self.retained_bytes
                    .fetch_sub(evicted.content.approx_bytes, Ordering::Relaxed);
                return true;
            }
            false
        }

        #[cfg(test)]
        fn evict_oldest_across_shards(&self) -> bool {
            let _cap_guard = lock_or_recover(&self.capacity_mu);
            self.evict_oldest_across_shards_locked()
        }

        fn evict_oldest_holding_guard_for_stall_probe(&self) -> bool {
            // Models the frozen src/orchestrator.rs:342-360 scan that holds oldest shard's MutexGuard
            // while traversing remaining shards.
            let mut oldest: Option<(
                StdInstant,
                std::sync::MutexGuard<'_, Vec<MirrorCachedEntry>>,
            )> = None;
            for shard in &self.shards {
                if let Ok(guard) = shard.lock()
                    && let Some(first) = guard.first()
                    && oldest
                        .as_ref()
                        .is_none_or(|(best_time, _)| first.last_accessed < *best_time)
                {
                    oldest = Some((first.last_accessed, guard));
                }
            }
            if let Some((_, mut guard)) = oldest {
                let evicted = guard.remove(0);
                self.entries.fetch_sub(1, Ordering::Relaxed);
                self.retained_bytes
                    .fetch_sub(evicted.content.approx_bytes, Ordering::Relaxed);
                return true;
            }
            false
        }

        fn insert(&self, key: MirrorSourceKey, content: Arc<MirrorSourceContent>) {
            if !self.is_enabled() || content.approx_bytes > self.config.max_bytes {
                return;
            }
            let _cap_guard = lock_or_recover(&self.capacity_mu);
            let now = StdInstant::now();
            let shard_idx = Self::shard_index(&key);
            if let Ok(mut guard) = self.shards[shard_idx].lock()
                && let Some(pos) = guard.iter().position(|e| e.key == key)
            {
                let existing_fresh = !self.config.ttl.is_zero()
                    && now.duration_since(guard[pos].cached_at) < self.config.ttl;
                if guard[pos].content.links_extracted
                    && !content.links_extracted
                    && (existing_fresh
                        || guard[pos].content.observed_at_ms >= content.observed_at_ms
                        || (content.etag.is_some() && content.etag == guard[pos].content.etag))
                {
                    return;
                }
                let removed = guard.remove(pos);
                self.entries.fetch_sub(1, Ordering::Relaxed);
                self.retained_bytes
                    .fetch_sub(removed.content.approx_bytes, Ordering::Relaxed);
            }
            while self.entries.load(Ordering::Relaxed) > 0
                && (self.entries.load(Ordering::Relaxed) >= self.config.max_entries
                    || self
                        .retained_bytes
                        .load(Ordering::Relaxed)
                        .saturating_add(content.approx_bytes)
                        > self.config.max_bytes)
            {
                if !self.evict_oldest_across_shards_locked() {
                    break;
                }
            }
            if let Ok(mut guard) = self.shards[shard_idx].lock() {
                self.entries.fetch_add(1, Ordering::Relaxed);
                self.retained_bytes
                    .fetch_add(content.approx_bytes, Ordering::Relaxed);
                guard.push(MirrorCachedEntry {
                    key,
                    content,
                    cached_at: now,
                    last_accessed: now,
                });
            }
        }

        fn stats(&self) -> CacheStats {
            CacheStats {
                hits: self.hits.load(Ordering::Relaxed),
                revalidated_304: self.revalidated_304.load(Ordering::Relaxed),
                misses: self.misses.load(Ordering::Relaxed),
                entries: self.entries.load(Ordering::Relaxed),
                retained_bytes: self.retained_bytes.load(Ordering::Relaxed),
            }
        }
    }

    fn build_h2_origin_client(
        origin_addr: SocketAddr,
        ca_pem_path: &str,
        timeout: Duration,
        host: &str,
    ) -> Result<Client, String> {
        athena_core_v2::network::initialize_tls_provider()
            .map_err(|e| format!("tls_provider: {e}"))?;
        let pem = std::fs::read(ca_pem_path).map_err(|e| format!("ca read: {e}"))?;
        let ca = Certificate::from_pem(&pem).map_err(|e| format!("ca parse: {e}"))?;
        Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .tls_certs_only([ca])
            .resolve_to_addrs(host, &[origin_addr])
            .connect_timeout(timeout)
            .timeout(timeout)
            .pool_max_idle_per_host(8)
            .build()
            .map_err(|e| format!("client build: {e}"))
    }

    struct MirrorEngine {
        client: Client,
        source_flights: SingleFlight<MirrorSourceKey, MirrorSourceContent, String>,
        upgraded_source_flights: SingleFlight<MirrorSourceKey, MirrorSourceContent, String>,
        cache: Arc<MirrorSourceCache>,
        cpu_permits: Arc<Semaphore>,
        parse_boilerplate: BoilerplatePolicy,
        max_words_per_chunk: usize,
        max_html_nodes: usize,
        origin_fetches: AtomicUsize,
        upgraded_fetches: AtomicUsize,
    }

    impl MirrorEngine {
        fn new(client: Client, cache_cfg: CacheConfig) -> Self {
            Self::with_cpu_workers(client, cache_cfg, 8, BoilerplatePolicy::FullDom)
        }

        fn matching_real_engine(
            client: Client,
            cache_cfg: CacheConfig,
            max_html_nodes: usize,
        ) -> Self {
            Self {
                client,
                source_flights: SingleFlight::new(),
                upgraded_source_flights: SingleFlight::new(),
                cache: Arc::new(MirrorSourceCache::new(cache_cfg)),
                cpu_permits: Arc::new(Semaphore::new(8)),
                parse_boilerplate: BoilerplatePolicy::FullDom,
                max_words_per_chunk: 1000,
                max_html_nodes: max_html_nodes.max(1),
                origin_fetches: AtomicUsize::new(0),
                upgraded_fetches: AtomicUsize::new(0),
            }
        }

        fn with_cpu_workers(
            client: Client,
            cache_cfg: CacheConfig,
            max_cpu_workers: usize,
            parse_boilerplate: BoilerplatePolicy,
        ) -> Self {
            Self {
                client,
                source_flights: SingleFlight::new(),
                upgraded_source_flights: SingleFlight::new(),
                cache: Arc::new(MirrorSourceCache::new(cache_cfg)),
                cpu_permits: Arc::new(Semaphore::new(max_cpu_workers.max(1))),
                parse_boilerplate,
                max_words_per_chunk: 1200,
                max_html_nodes: 250_000,
                origin_fetches: AtomicUsize::new(0),
                upgraded_fetches: AtomicUsize::new(0),
            }
        }

        async fn resolve_flight(
            &self,
            is_upgrade: bool,
            source_key: MirrorSourceKey,
            need_links: bool,
        ) -> Result<Arc<MirrorSourceContent>, String> {
            let fetch_url =
                Url::parse(&source_key.url).map_err(|e| format!("invalid source_key.url: {e}"))?;
            let flights = if is_upgrade {
                &self.upgraded_source_flights
            } else {
                &self.source_flights
            };
            let boilerplate = self.parse_boilerplate;
            let max_words_per_chunk = self.max_words_per_chunk;
            let max_html_nodes = self.max_html_nodes;
            for _ in 0..16 {
                let client = self.client.clone();
                let cache = Arc::clone(&self.cache);
                let cpu_permits = Arc::clone(&self.cpu_permits);
                let source_key = source_key.clone();
                let fetch_url = fetch_url.clone();
                match flights
                    .call(source_key.clone(), || async move {
                        let (fresh_hit, stale_cand) = cache.lookup(&source_key, need_links);
                        if let Some(hit) = fresh_hit {
                            return Ok((*hit).cached_hit());
                        }
                        let mut req = client.get(fetch_url.clone());
                        if let Some(cand) = &stale_cand
                            && let Some(etag) = &cand.etag
                        {
                            req = req.header(reqwest::header::IF_NONE_MATCH, etag.as_str());
                        }
                        let resp = req.send().await.map_err(|e| format!("http: {e}"))?;
                        let status = resp.status().as_u16();
                        let etag = resp
                            .headers()
                            .get(reqwest::header::ETAG)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        self.origin_fetches.fetch_add(1, Ordering::SeqCst);
                        if is_upgrade {
                            self.upgraded_fetches.fetch_add(1, Ordering::SeqCst);
                        }
                        if status == 304
                            && let Some(refreshed) =
                                cache.record_revalidated(&source_key, etag.clone())
                        {
                            return Ok((*refreshed).cached_hit());
                        }
                        let bytes = resp.bytes().await.map_err(|e| format!("body: {e}"))?;
                        let bytes_downloaded = bytes.len();
                        let html_owned = std::str::from_utf8(&bytes)
                            .map_err(|_| "utf8".to_string())?
                            .to_owned();
                        let permit = cpu_permits
                            .acquire_owned()
                            .await
                            .map_err(|e| format!("cpu_permit: {e}"))?;
                        let url_for_parse = fetch_url.clone();
                        let page = tokio::task::spawn_blocking(move || {
                            let _permit_guard = permit;
                            projection::parse_html_with_limits(
                                &html_owned,
                                &url_for_parse,
                                ParseLimits {
                                    include_links: need_links,
                                    boilerplate,
                                    max_words_per_chunk,
                                    max_nodes: max_html_nodes,
                                    max_parser_nodes: max_html_nodes,
                                    ..ParseLimits::default()
                                },
                            )
                        })
                        .await
                        .map_err(|e| format!("parse join: {e}"))?
                        .map_err(|e| e.to_string())?;
                        let approx_bytes =
                            bytes_downloaded.saturating_add(projection_retained_bytes(&page));
                        let content = Arc::new(MirrorSourceContent {
                            page: Arc::new(page),
                            prepared_rank: Arc::new(OnceLock::new()),
                            query_evaluations: Arc::new(AtomicUsize::new(0)),
                            etag,
                            links_extracted: need_links,
                            status,
                            bytes_downloaded,
                            observed_at_ms: 1_700_000_000_000,
                            approx_bytes,
                        });
                        if (200..300).contains(&status) {
                            cache.insert(source_key, Arc::clone(&content));
                        }
                        let mut fresh = (*content).cached_hit();
                        fresh.bytes_downloaded = bytes_downloaded;
                        Ok(fresh)
                    })
                    .await
                {
                    Ok(content) => return Ok(content),
                    Err(FlightError::Fetch(err)) => return Err((*err).clone()),
                    Err(FlightError::Cancelled) => {
                        tokio::task::yield_now().await;
                    }
                }
            }
            Err("cancelled".to_string())
        }

        async fn retrieve_aae(
            &self,
            source_key: MirrorSourceKey,
            query: &str,
            link_mode: LinkMode,
        ) -> Result<(String, Arc<MirrorSourceContent>), String> {
            self.retrieve_aae_with_limit(source_key, query, link_mode, 6)
                .await
        }

        async fn retrieve_aae_with_limit(
            &self,
            source_key: MirrorSourceKey,
            query: &str,
            link_mode: LinkMode,
            highlight_limit: usize,
        ) -> Result<(String, Arc<MirrorSourceContent>), String> {
            let fetch_url =
                Url::parse(&source_key.url).map_err(|e| format!("invalid source_key.url: {e}"))?;
            let need_links = link_mode != LinkMode::None;
            let mut source = self
                .resolve_flight(false, source_key.clone(), need_links)
                .await?;
            if need_links && !source.links_extracted {
                source = self.resolve_flight(true, source_key, true).await?;
            }
            let eval_idx = source.query_evaluations.fetch_add(1, Ordering::Relaxed);
            let prepared_ref = if eval_idx > 0 {
                Some(
                    source
                        .prepared_rank
                        .get_or_init(|| PreparedRank::new(&source.page.chunks)),
                )
            } else {
                source.prepared_rank.get()
            };
            let jsonl = aae::export_jsonl_with_link_mode_and_prepared(
                &source.page,
                &fetch_url,
                source.observed_at_ms,
                Some(query),
                highlight_limit,
                16 * 1024 * 1024,
                link_mode,
                prepared_ref,
            )
            .map_err(|e| e.to_string())?;
            Ok((jsonl, source))
        }
    }

    async fn execute_real_open_loop_family(
        seed: u64,
        arrivals_ns: &[u64],
        max_inflight_concurrency: usize,
        engine: Arc<MirrorEngine>,
        corpus_keys: Arc<Vec<MirrorSourceKey>>,
    ) -> Result<(Value, usize, usize), String> {
        const QUERIES: [&str; 8] = [
            "alpha beta consensus",
            "quorum latency tail",
            "shard epoch witness",
            "singleflight coalescing segment",
            "gamma delta deterministic",
            "beta quorum epoch",
            "alpha tail witness",
            "consensus shard latency",
        ];
        let total = arrivals_ns.len();
        let conc_cap = max_inflight_concurrency.max(256);
        if total == 0 {
            let empty = json!({
                "sample_count": 0,
                "elapsed_wall_ms": 0.0,
                "live_origin_fetches": 0,
                "max_inflight_concurrency": conc_cap,
                "peak_inflight": 0,
                "pacer_lag_p50_ns": 0,
                "pacer_lag_p99_ns": 0,
                "uncorrected_ns": {"p50": 0, "p95": 0, "p99": 0, "p99_9": 0, "p99_99": 0},
                "co_corrected_ns": {"p50": 0, "p95": 0, "p99": 0, "p99_9": 0, "p99_99": 0},
            });
            return Ok((empty, 0, 0));
        }

        let arrivals = Arc::new(arrivals_ns.to_vec());
        let svc_samples: Arc<Vec<AtomicU64>> =
            Arc::new((0..total).map(|_| AtomicU64::new(0)).collect());
        let co_samples: Arc<Vec<AtomicU64>> =
            Arc::new((0..total).map(|_| AtomicU64::new(0)).collect());
        let pacer_lags: Arc<Vec<AtomicU64>> =
            Arc::new((0..total).map(|_| AtomicU64::new(0)).collect());
        let inflight_sem = Arc::new(Semaphore::new(conc_cap));
        let active_inflight = Arc::new(AtomicUsize::new(0));
        let peak_inflight = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let all_done = Arc::new(Notify::new());
        let first_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let fetches_before = engine.origin_fetches.load(Ordering::SeqCst);
        let rt_handle = tokio::runtime::Handle::current();
        let arr_pacer = Arc::clone(&arrivals);
        let svc_pacer = Arc::clone(&svc_samples);
        let co_pacer = Arc::clone(&co_samples);
        let lag_pacer = Arc::clone(&pacer_lags);
        let sem_pacer = Arc::clone(&inflight_sem);
        let act_pacer = Arc::clone(&active_inflight);
        let peak_pacer = Arc::clone(&peak_inflight);
        let comp_pacer = Arc::clone(&completed);
        let done_pacer = Arc::clone(&all_done);
        let err_pacer = Arc::clone(&first_err);
        let eng_pacer = Arc::clone(&engine);
        let keys_pacer = Arc::clone(&corpus_keys);

        let epoch = StdInstant::now();
        let pacer_join = std::thread::spawn(move || {
            for idx in 0..total {
                let sched = Duration::from_nanos(arr_pacer[idx]);
                loop {
                    let now = epoch.elapsed();
                    if now >= sched {
                        break;
                    }
                    let diff = sched - now;
                    if diff > Duration::from_millis(15) {
                        std::thread::sleep(Duration::from_millis(1));
                    } else if diff > Duration::from_millis(2) {
                        std::thread::yield_now();
                    } else {
                        std::hint::spin_loop();
                    }
                }
                let dispatched_at = epoch.elapsed();
                lag_pacer[idx].store(
                    dispatched_at.saturating_sub(sched).as_nanos() as u64,
                    Ordering::Relaxed,
                );

                let sem_c = Arc::clone(&sem_pacer);
                let act_c = Arc::clone(&act_pacer);
                let peak_c = Arc::clone(&peak_pacer);
                let svc_c = Arc::clone(&svc_pacer);
                let co_c = Arc::clone(&co_pacer);
                let comp_c = Arc::clone(&comp_pacer);
                let done_c = Arc::clone(&done_pacer);
                let err_c = Arc::clone(&err_pacer);
                let eng_c = Arc::clone(&eng_pacer);
                let keys_c = Arc::clone(&keys_pacer);

                rt_handle.spawn(async move {
                    let Ok(_permit) = sem_c.acquire().await else {
                        if comp_c.fetch_add(1, Ordering::AcqRel) + 1 == total {
                            done_c.notify_one();
                        }
                        return;
                    };
                    let cur = act_c.fetch_add(1, Ordering::AcqRel) + 1;
                    peak_c.fetch_max(cur, Ordering::AcqRel);

                    let t_start = epoch.elapsed();
                    let pick = philox_4x32_10(
                        [idx as u32, (idx >> 32) as u32, 9, 0xC200_2026],
                        [seed as u32, (seed >> 32) as u32],
                    );
                    let key_idx = (pick[0] as usize) % keys_c.len();
                    let query = QUERIES[(pick[1] as usize) & 7];
                    let res = eng_c
                        .retrieve_aae(keys_c[key_idx].clone(), query, LinkMode::None)
                        .await;
                    let t_done = epoch.elapsed();
                    act_c.fetch_sub(1, Ordering::AcqRel);

                    match res {
                        Ok(_) => {
                            let svc_ns = t_done.saturating_sub(t_start).as_nanos() as u64;
                            let co_ns = t_done.saturating_sub(sched).as_nanos() as u64;
                            svc_c[idx].store(svc_ns, Ordering::Relaxed);
                            co_c[idx].store(co_ns, Ordering::Relaxed);
                        }
                        Err(e) => {
                            let mut g = lock_or_recover(&err_c);
                            if g.is_none() {
                                *g = Some(e);
                            }
                        }
                    }
                    if comp_c.fetch_add(1, Ordering::AcqRel) + 1 == total {
                        done_c.notify_one();
                    }
                });
            }
        });

        while completed.load(Ordering::Acquire) < total {
            all_done.notified().await;
        }
        let elapsed_wall_ms = epoch.elapsed().as_secs_f64() * 1000.0;
        tokio::task::spawn_blocking(move || pacer_join.join())
            .await
            .map_err(|e| format!("pacer join task: {e}"))?
            .map_err(|_| "open-loop pacer thread panicked".to_string())?;

        if let Some(err) = lock_or_recover(&first_err).clone() {
            return Err(err);
        }

        let fetches_delta = engine
            .origin_fetches
            .load(Ordering::SeqCst)
            .saturating_sub(fetches_before);
        let mut uncorrected: Vec<u64> = svc_samples
            .iter()
            .map(|a| a.load(Ordering::Relaxed))
            .collect();
        let mut co_corrected: Vec<u64> = co_samples
            .iter()
            .map(|a| a.load(Ordering::Relaxed))
            .collect();
        let mut lags: Vec<u64> = pacer_lags
            .iter()
            .map(|a| a.load(Ordering::Relaxed))
            .collect();
        uncorrected.sort_unstable();
        co_corrected.sort_unstable();
        lags.sort_unstable();
        let count_exec = co_corrected.len();
        let summary = json!({
            "sample_count": count_exec,
            "elapsed_wall_ms": elapsed_wall_ms,
            "live_origin_fetches": fetches_delta,
            "max_inflight_concurrency": conc_cap,
            "peak_inflight": peak_inflight.load(Ordering::Acquire),
            "pacer_lag_p50_ns": quantile_sorted_ns(&lags, 0.50),
            "pacer_lag_p99_ns": quantile_sorted_ns(&lags, 0.99),
            "uncorrected_ns": {
                "p50": quantile_sorted_ns(&uncorrected, 0.50),
                "p95": quantile_sorted_ns(&uncorrected, 0.95),
                "p99": quantile_sorted_ns(&uncorrected, 0.99),
                "p99_9": quantile_sorted_ns(&uncorrected, 0.999),
                "p99_99": quantile_sorted_ns(&uncorrected, 0.9999),
            },
            "co_corrected_ns": {
                "p50": quantile_sorted_ns(&co_corrected, 0.50),
                "p95": quantile_sorted_ns(&co_corrected, 0.95),
                "p99": quantile_sorted_ns(&co_corrected, 0.99),
                "p99_9": quantile_sorted_ns(&co_corrected, 0.999),
                "p99_99": quantile_sorted_ns(&co_corrected, 0.9999),
            },
        });
        Ok((summary, count_exec, fetches_delta))
    }

    async fn run_c2_open_loop_arrival_study(
        client: &Client,
        params: &Value,
    ) -> Result<Value, String> {
        let seed = params
            .get("seed")
            .and_then(Value::as_u64)
            .unwrap_or(20_261_105);
        let n_each = params
            .get("arrivals_per_family")
            .or_else(|| params.get("arrivals_per_process"))
            .and_then(Value::as_u64)
            .unwrap_or(100_000) as usize;
        let max_inflight_concurrency = params
            .get("open_loop_concurrency")
            .or_else(|| params.get("open_loop_workers"))
            .and_then(Value::as_u64)
            .unwrap_or(512)
            .clamp(256, 4_096) as usize;

        let pkey = Arc::new(MirrorPolicyKey::from(&FetchPolicy::for_host(
            "origin.athena.test",
        )));
        let corpus_keys: Arc<Vec<MirrorSourceKey>> = Arc::new(
            (0..32usize)
                .map(|idx| MirrorSourceKey {
                    url: format!("https://origin.athena.test/corpus/doc/{idx}"),
                    tenant_partition: "t-c2-openloop".to_owned(),
                    policy: Arc::clone(&pkey),
                })
                .collect(),
        );

        let cal_engine = MirrorEngine::new(
            client.clone(),
            CacheConfig {
                max_entries: 128,
                max_bytes: 16 * 1024 * 1024,
                ttl: Duration::from_secs(300),
            },
        );
        for k in corpus_keys.iter() {
            let _ = cal_engine
                .retrieve_aae(k.clone(), "alpha beta consensus", LinkMode::None)
                .await?;
            let _ = cal_engine
                .retrieve_aae(k.clone(), "quorum latency tail", LinkMode::None)
                .await?;
        }
        let mut best_window_unit_ns = u64::MAX;
        let cal_window = 512usize;
        for w in 0..5usize {
            let w_t0 = StdInstant::now();
            for i in 0..cal_window {
                let _ = cal_engine
                    .retrieve_aae(
                        corpus_keys[(w * cal_window + i) % corpus_keys.len()].clone(),
                        "alpha beta consensus",
                        LinkMode::None,
                    )
                    .await?;
            }
            if w > 0 {
                let unit_ns = (w_t0.elapsed().as_nanos() as u64 / cal_window as u64).max(1_000);
                best_window_unit_ns = best_window_unit_ns.min(unit_ns);
            }
        }
        let measured_unit_ns = best_window_unit_ns;
        let runtime_worker_threads = 8usize;
        let capacity_hz = (runtime_worker_threads as f64) * 1e9 / (measured_unit_ns as f64);
        let lambda_hz = (0.35 * capacity_hz).clamp(28_000.0, 44_000.0);

        let branching_ratio = 0.92;
        let mu_hz = lambda_hz * (1.0 - branching_ratio);
        let beta_hz = 8_000.0;
        let alpha_hz = beta_hz * branching_ratio;

        let poisson = generate_poisson_arrivals_ns(seed, n_each, lambda_hz);
        let (hawkes, hawkes_burned_in) = generate_hawkes_arrivals_with_burn_in(
            seed ^ 0x55AA_55AA,
            n_each,
            mu_hz,
            alpha_hz,
            beta_hz,
        );
        let poisson_fano = fano_dispersion(&poisson, 10_000_000);
        let hawkes_fano = fano_dispersion(&hawkes, 10_000_000);

        let ttl_open_loop = Duration::from_millis(250);
        let poisson_engine = Arc::new(MirrorEngine::new(
            client.clone(),
            CacheConfig {
                max_entries: 128,
                max_bytes: 16 * 1024 * 1024,
                ttl: ttl_open_loop,
            },
        ));
        for k in corpus_keys.iter() {
            let _ = poisson_engine
                .retrieve_aae(k.clone(), "alpha beta consensus", LinkMode::None)
                .await?;
        }
        let (poisson_q, poisson_exec, poisson_fetches) = execute_real_open_loop_family(
            seed,
            &poisson,
            max_inflight_concurrency,
            poisson_engine,
            Arc::clone(&corpus_keys),
        )
        .await?;

        let hawkes_engine = Arc::new(MirrorEngine::new(
            client.clone(),
            CacheConfig {
                max_entries: 128,
                max_bytes: 16 * 1024 * 1024,
                ttl: ttl_open_loop,
            },
        ));
        for k in corpus_keys.iter() {
            let _ = hawkes_engine
                .retrieve_aae(k.clone(), "alpha beta consensus", LinkMode::None)
                .await?;
        }
        let (hawkes_q, hawkes_exec, hawkes_fetches) = execute_real_open_loop_family(
            seed ^ 1,
            &hawkes,
            max_inflight_concurrency,
            hawkes_engine,
            corpus_keys,
        )
        .await?;

        Ok(json!({
            "generator": "philox_4x32_10",
            "execution_mode": "real_wall_clock_open_loop_mirror_engine",
            "dispatcher_mode": "dedicated_pacer_nonblocking_open_loop",
            "workers": max_inflight_concurrency,
            "max_inflight_concurrency": max_inflight_concurrency,
            "runtime_worker_threads": runtime_worker_threads,
            "post_hoc_stretching": false,
            "hawkes_stationary_burn_in": hawkes_burned_in,
            "hawkes_branching_ratio": branching_ratio,
            "arrivals_per_family": n_each,
            "total_arrivals_generated": poisson.len() + hawkes.len(),
            "real_requests_executed": poisson_exec + hawkes_exec,
            "calibrated_retrieve_aae_ns": measured_unit_ns,
            "target_mean_rate_hz": lambda_hz,
            "poisson_revalidation_fetches": poisson_fetches,
            "hawkes_revalidation_fetches": hawkes_fetches,
            "poisson": { "fano_10ms": poisson_fano, "latency": poisson_q },
            "hawkes": { "fano_10ms": hawkes_fano, "latency": hawkes_q },
        }))
    }

    fn run_c1_siphash_and_mutex_stall() -> Result<Value, String> {
        let base_url = Url::parse("https://origin.athena.test/c1").map_err(|e| e.to_string())?;
        let small_page = Arc::new(
            projection::parse_html_with_limits(
                "<!doctype html><html><body><main><article><p>Shard probe entry.</p></article></main></body></html>",
                &base_url,
                ParseLimits::default(),
            )
            .map_err(|e| e.to_string())?,
        );
        let policy_key = Arc::new(MirrorPolicyKey::from(&FetchPolicy::for_host(
            "origin.athena.test",
        )));

        let mut collided_keys = Vec::with_capacity(4096);
        let mut uniform_keys = Vec::with_capacity(4096);
        let mut cand_id = 0usize;
        while collided_keys.len() < 4096 {
            let k = MirrorSourceKey {
                url: format!("https://origin.athena.test/item/{cand_id}"),
                tenant_partition: "tenant-c1".to_owned(),
                policy: Arc::clone(&policy_key),
            };
            if uniform_keys.len() < 4096 {
                uniform_keys.push(k.clone());
            }
            if MirrorSourceCache::shard_index(&k) == 0 {
                collided_keys.push(k);
            }
            cand_id += 1;
        }

        let make_content = || {
            Arc::new(MirrorSourceContent {
                page: Arc::clone(&small_page),
                prepared_rank: Arc::new(OnceLock::new()),
                query_evaluations: Arc::new(AtomicUsize::new(0)),
                etag: None,
                links_extracted: false,
                status: 200,
                bytes_downloaded: 128,
                observed_at_ms: 0,
                approx_bytes: 512,
            })
        };

        let cache_collided = MirrorSourceCache::new(CacheConfig {
            max_entries: 8192,
            max_bytes: 64 * 1024 * 1024,
            ttl: Duration::from_secs(300),
        });
        let cache_uniform = MirrorSourceCache::new(CacheConfig {
            max_entries: 8192,
            max_bytes: 64 * 1024 * 1024,
            ttl: Duration::from_secs(300),
        });

        let t_ins_col = StdInstant::now();
        for k in &collided_keys {
            cache_collided.insert(k.clone(), make_content());
        }
        let collided_insert_ns = t_ins_col.elapsed().as_nanos() as u64;

        let t_ins_uni = StdInstant::now();
        for k in &uniform_keys {
            cache_uniform.insert(k.clone(), make_content());
        }
        let uniform_insert_ns = t_ins_uni.elapsed().as_nanos() as u64;

        let t_lkp_col = StdInstant::now();
        for k in &collided_keys {
            let _ = cache_collided.lookup(k, false);
        }
        let collided_lookup_ns = t_lkp_col.elapsed().as_nanos() as u64;

        let t_lkp_uni = StdInstant::now();
        for k in &uniform_keys {
            let _ = cache_uniform.lookup(k, false);
        }
        let uniform_lookup_ns = t_lkp_uni.elapsed().as_nanos() as u64;

        let collided_shards = cache_collided.shard_lengths();
        let uniform_shards = cache_uniform.shard_lengths();

        // Cross-shard held-MutexGuard reader stall (`src/orchestrator.rs:342-360`):
        let stall_cache = Arc::new(MirrorSourceCache::new(CacheConfig {
            max_entries: 64,
            max_bytes: 16 * 1024 * 1024,
            ttl: Duration::from_secs(300),
        }));
        let key_shard0 = collided_keys[0].clone();
        stall_cache.insert(key_shard0.clone(), make_content());
        let uncontended_t0 = StdInstant::now();
        let _ = stall_cache.lookup(&key_shard0, false);
        let uncontended_reader_ns = uncontended_t0.elapsed().as_nanos() as u64;

        let hold_ms = 35u64;
        let (s15_locked_tx, s15_locked_rx) = std::sync::mpsc::sync_channel(0);
        let c_s15 = Arc::clone(&stall_cache);
        let t_s15 = std::thread::spawn(move || {
            let _g15 = lock_or_recover(&c_s15.shards[15]);
            let _ = s15_locked_tx.send(());
            std::thread::sleep(Duration::from_millis(hold_ms));
        });
        s15_locked_rx.recv().map_err(|e| e.to_string())?;

        let c_evict = Arc::clone(&stall_cache);
        let t_evict =
            std::thread::spawn(move || c_evict.evict_oldest_holding_guard_for_stall_probe());
        std::thread::sleep(Duration::from_millis(4));

        let stalled_t0 = StdInstant::now();
        let _ = stall_cache.lookup(&key_shard0, false);
        let stalled_reader_ns = stalled_t0.elapsed().as_nanos() as u64;
        let _ = t_evict.join();
        let _ = t_s15.join();

        Ok(json!({
            "siphash_collision_attack": {
                "collided_keys": 4096,
                "candidates_scanned": cand_id,
                "collided_shard_lengths": collided_shards,
                "uniform_shard_lengths": uniform_shards,
                "shard_0_occupancy_ratio": (collided_shards[0] as f64) / 4096.0,
                "collided_insert_ns": collided_insert_ns,
                "uniform_insert_ns": uniform_insert_ns,
                "collided_lookup_ns": collided_lookup_ns,
                "uniform_lookup_ns": uniform_lookup_ns,
                "lookup_slowdown_ratio": (collided_lookup_ns as f64) / (uniform_lookup_ns.max(1) as f64),
            },
            "cross_shard_mutex_guard_stall": {
                "shard_15_hold_ms": hold_ms,
                "uncontended_shard0_reader_ns": uncontended_reader_ns,
                "stalled_shard0_reader_ns": stalled_reader_ns,
                "stall_amplification_ratio": (stalled_reader_ns as f64) / (uncontended_reader_ns.max(1) as f64),
            }
        }))
    }

    fn extract_highlighted_block_indices(aae_jsonl: &str) -> Vec<String> {
        let mut out = Vec::new();
        for line in aae_jsonl.lines() {
            let Ok(val) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if val.get("type").and_then(Value::as_str) == Some("block")
                && val.get("highlight").and_then(Value::as_bool) == Some(true)
                && let Some(id_str) = val.get("id").and_then(Value::as_str)
            {
                out.push(id_str.to_owned());
            }
        }
        out
    }

    fn canonical_aae_blake3_without_observed_ts(aae_jsonl: &str) -> String {
        let mut hasher = blake3::Hasher::new();
        for (idx, line) in aae_jsonl.lines().enumerate() {
            if idx == 0
                && let Ok(mut meta) = serde_json::from_str::<Value>(line)
                && meta.get("type").and_then(Value::as_str) == Some("meta")
            {
                if let Some(obj) = meta.as_object_mut() {
                    obj.insert("fetched_at_unix_ms".to_owned(), json!(0));
                }
                if let Ok(canon) = serde_json::to_string(&meta) {
                    hasher.update(canon.as_bytes());
                    hasher.update(b"\n");
                    continue;
                }
            }
            hasher.update(line.as_bytes());
            hasher.update(b"\n");
        }
        hasher.finalize().to_hex().to_string()
    }

    enum LiveProbeError {
        PolicyGate(String),
        Transient(String),
    }

    fn classify_engine_flight_error(err: &FlightError<PipelineError>) -> LiveProbeError {
        match err {
            FlightError::Fetch(pe) => match pe.as_ref() {
                PipelineError::BadUrl => LiveProbeError::PolicyGate(format!("{err:?}")),
                PipelineError::Transport(
                    FetchError::InvalidUrl
                    | FetchError::DeniedHost
                    | FetchError::DeniedAddress
                    | FetchError::InvalidPolicy
                    | FetchError::InvalidValidator,
                ) => LiveProbeError::PolicyGate(format!("{err:?}")),
                _ => LiveProbeError::Transient(format!("{err:?}")),
            },
            FlightError::Cancelled => LiveProbeError::Transient("Cancelled".to_owned()),
        }
    }

    async fn probe_live_https_q1_vs_q2_plus(url_str: &str) -> Result<Value, LiveProbeError> {
        let live_parsed =
            Url::parse(url_str).map_err(|e| LiveProbeError::PolicyGate(e.to_string()))?;
        let live_host = live_parsed
            .host_str()
            .ok_or_else(|| {
                LiveProbeError::PolicyGate("real_engine_live_url missing host".to_owned())
            })?
            .to_owned();
        let mut live_pol = FetchPolicy::for_host(&live_host);
        live_pol.connect_timeout = Duration::from_secs(4);
        live_pol.request_timeout = Duration::from_secs(6);

        let real_live_eng = Engine::with_config(EngineConfig {
            max_origin_inflight: 8,
            max_cpu_workers: 8,
            max_html_nodes: 8192,
            max_pending: 64,
            cache: CacheConfig {
                max_entries: 64,
                max_bytes: 8 * 1024 * 1024,
                ttl: Duration::from_secs(300),
            },
        });
        let opts_nolinks = RetrieveOptions {
            include_links: false,
            link_mode: LinkMode::None,
            highlight_limit: 3,
            bypass_cache: false,
        };
        let opts_links_hl = RetrieveOptions {
            include_links: true,
            link_mode: LinkMode::HighlightedOnly,
            highlight_limit: 3,
            bypass_cache: false,
        };
        let (same_query, diff_query) = if live_host.contains("iana.org") {
            (
                "reserved domains rfc special",
                "internationalized arabic cyrillic script",
            )
        } else if live_host.contains("rfc-editor.org") {
            (
                "invalid localhost example domain",
                "security considerations dns",
            )
        } else {
            (
                "documentation domain examples",
                "permission operations avoid",
            )
        };
        let rkey_same = RequestKey {
            url: url_str.to_owned(),
            tenant_partition: "t-real-live".to_owned(),
            query: same_query.to_owned(),
        };
        let rkey_diff_query = RequestKey {
            url: url_str.to_owned(),
            tenant_partition: "t-real-live".to_owned(),
            query: diff_query.to_owned(),
        };

        let out_q1 = real_live_eng
            .retrieve_with_options(rkey_same.clone(), live_pol.clone(), opts_nolinks)
            .await
            .map_err(|e| classify_engine_flight_error(&e))?;
        let stats_q1 = real_live_eng.cache_stats();
        let q1_chunk_count = out_q1
            .aae_jsonl
            .lines()
            .next()
            .and_then(|line| serde_json::from_str::<Value>(line).ok())
            .and_then(|v| v.get("total_blocks").and_then(Value::as_u64))
            .unwrap_or(0);
        let q1_blake3 = blake3::hash(out_q1.aae_jsonl.as_bytes())
            .to_hex()
            .to_string();
        let q1_hl = extract_highlighted_block_indices(&out_q1.aae_jsonl);

        let out_q2 = real_live_eng
            .retrieve_with_options(rkey_same.clone(), live_pol.clone(), opts_nolinks)
            .await
            .map_err(|e| LiveProbeError::Transient(format!("real Engine Q2 failed: {e:?}")))?;
        let stats_q2 = real_live_eng.cache_stats();
        let q2_blake3 = blake3::hash(out_q2.aae_jsonl.as_bytes())
            .to_hex()
            .to_string();
        let q2_hl = extract_highlighted_block_indices(&out_q2.aae_jsonl);

        let out_q2_plus = real_live_eng
            .retrieve_with_options(rkey_same.clone(), live_pol.clone(), opts_nolinks)
            .await
            .map_err(|e| LiveProbeError::Transient(format!("real Engine Q2+ failed: {e:?}")))?;
        let stats_q2_plus = real_live_eng.cache_stats();
        let q2_plus_blake3 = blake3::hash(out_q2_plus.aae_jsonl.as_bytes())
            .to_hex()
            .to_string();
        let q2_plus_hl = extract_highlighted_block_indices(&out_q2_plus.aae_jsonl);

        let out_q3_diff = real_live_eng
            .retrieve_with_options(rkey_diff_query.clone(), live_pol.clone(), opts_nolinks)
            .await
            .map_err(|e| {
                LiveProbeError::Transient(format!("real Engine Q3 diff query failed: {e:?}"))
            })?;
        let stats_q3 = real_live_eng.cache_stats();
        let q3_diff_blake3 = blake3::hash(out_q3_diff.aae_jsonl.as_bytes())
            .to_hex()
            .to_string();
        let q3_diff_hl = extract_highlighted_block_indices(&out_q3_diff.aae_jsonl);

        let real_cold_diff_eng = Engine::with_config(EngineConfig {
            max_origin_inflight: 4,
            max_cpu_workers: 4,
            max_html_nodes: 8192,
            max_pending: 32,
            cache: CacheConfig {
                max_entries: 16,
                max_bytes: 8 * 1024 * 1024,
                ttl: Duration::from_secs(300),
            },
        });
        let out_cold_diff_q1 = real_cold_diff_eng
            .retrieve_with_options(rkey_diff_query, live_pol.clone(), opts_nolinks)
            .await
            .map_err(|e| {
                LiveProbeError::Transient(format!("real Engine cold diff Q1 failed: {e:?}"))
            })?;
        let cold_diff_q1_hl = extract_highlighted_block_indices(&out_cold_diff_q1.aae_jsonl);
        let q3_diff_warm_eq_cold_q1_canon =
            canonical_aae_blake3_without_observed_ts(&out_q3_diff.aae_jsonl)
                == canonical_aae_blake3_without_observed_ts(&out_cold_diff_q1.aae_jsonl);

        tokio::time::sleep(Duration::from_millis(3)).await;
        let out_q4_upgrade = real_live_eng
            .retrieve_with_options(rkey_same.clone(), live_pol.clone(), opts_links_hl)
            .await
            .map_err(|e| {
                LiveProbeError::Transient(format!("real Engine Q4 link upgrade failed: {e:?}"))
            })?;
        let stats_q4 = real_live_eng.cache_stats();
        let q4_upgrade_blake3 = blake3::hash(out_q4_upgrade.aae_jsonl.as_bytes())
            .to_hex()
            .to_string();
        let out_q5_repeat_q1 = real_live_eng
            .retrieve_with_options(rkey_same.clone(), live_pol.clone(), opts_nolinks)
            .await
            .map_err(|e| {
                LiveProbeError::Transient(format!("real Engine Q5 repeat Q1 failed: {e:?}"))
            })?;
        let stats_q5 = real_live_eng.cache_stats();
        let q5_repeat_q1_blake3 = blake3::hash(out_q5_repeat_q1.aae_jsonl.as_bytes())
            .to_hex()
            .to_string();

        let _ = athena_core_v2::network::initialize_tls_provider();
        let mirror_live_client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(6))
            .build()
            .map_err(|e| LiveProbeError::Transient(format!("mirror live client: {e}")))?;
        let mirror_live_eng = MirrorEngine::matching_real_engine(
            mirror_live_client,
            CacheConfig {
                max_entries: 64,
                max_bytes: 8 * 1024 * 1024,
                ttl: Duration::from_secs(300),
            },
            8192,
        );
        let mirror_pkey = Arc::new(MirrorPolicyKey::from(&live_pol));
        let mirror_skey = MirrorSourceKey {
            url: live_parsed.as_str().to_owned(),
            tenant_partition: "t-real-live".to_owned(),
            policy: mirror_pkey,
        };
        let (m_q1_jsonl, m_src_q1) = mirror_live_eng
            .retrieve_aae_with_limit(mirror_skey.clone(), same_query, LinkMode::None, 3)
            .await
            .map_err(LiveProbeError::Transient)?;
        let m_prepared_after_q1 = m_src_q1.prepared_rank.get().is_some();
        let (m_q2_jsonl, m_src_q2) = mirror_live_eng
            .retrieve_aae_with_limit(mirror_skey.clone(), same_query, LinkMode::None, 3)
            .await
            .map_err(LiveProbeError::Transient)?;
        let m_prepared_after_q2 = m_src_q2.prepared_rank.get().is_some();
        let (m_q2_plus_jsonl, _) = mirror_live_eng
            .retrieve_aae_with_limit(mirror_skey.clone(), same_query, LinkMode::None, 3)
            .await
            .map_err(LiveProbeError::Transient)?;
        let (m_q3_diff_jsonl, _) = mirror_live_eng
            .retrieve_aae_with_limit(mirror_skey.clone(), diff_query, LinkMode::None, 3)
            .await
            .map_err(LiveProbeError::Transient)?;
        let (m_q4_upgrade_jsonl, _) = mirror_live_eng
            .retrieve_aae_with_limit(mirror_skey, same_query, LinkMode::HighlightedOnly, 3)
            .await
            .map_err(LiveProbeError::Transient)?;

        let m_chunk_count = m_src_q1.page.chunks.len() as u64;
        let m_q1_hl = extract_highlighted_block_indices(&m_q1_jsonl);
        let m_q2_plus_hl = extract_highlighted_block_indices(&m_q2_plus_jsonl);
        let m_q3_diff_hl = extract_highlighted_block_indices(&m_q3_diff_jsonl);
        let canon_q1_eq = canonical_aae_blake3_without_observed_ts(&out_q1.aae_jsonl)
            == canonical_aae_blake3_without_observed_ts(&m_q1_jsonl);
        let canon_q2_eq = canonical_aae_blake3_without_observed_ts(&out_q2.aae_jsonl)
            == canonical_aae_blake3_without_observed_ts(&m_q2_jsonl);
        let canon_q2_plus_eq = canonical_aae_blake3_without_observed_ts(&out_q2_plus.aae_jsonl)
            == canonical_aae_blake3_without_observed_ts(&m_q2_plus_jsonl);
        let canon_q3_diff_eq = canonical_aae_blake3_without_observed_ts(&out_q3_diff.aae_jsonl)
            == canonical_aae_blake3_without_observed_ts(&m_q3_diff_jsonl);
        let canon_q4_upgrade_eq =
            canonical_aae_blake3_without_observed_ts(&out_q4_upgrade.aae_jsonl)
                == canonical_aae_blake3_without_observed_ts(&m_q4_upgrade_jsonl);

        let real_ttl_eng = Engine::with_config(EngineConfig {
            max_origin_inflight: 4,
            max_cpu_workers: 4,
            max_html_nodes: 8192,
            max_pending: 32,
            cache: CacheConfig {
                max_entries: 16,
                max_bytes: 4 * 1024 * 1024,
                ttl: Duration::from_millis(25),
            },
        });
        let ttl_out_1 = real_ttl_eng
            .retrieve(rkey_same.clone(), live_pol.clone())
            .await
            .map_err(|e| LiveProbeError::Transient(format!("real TTL Engine Q1 failed: {e:?}")))?;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let ttl_out_2 = real_ttl_eng
            .retrieve(rkey_same, live_pol)
            .await
            .map_err(|e| LiveProbeError::Transient(format!("real TTL Engine Q2 failed: {e:?}")))?;
        let ttl_stats = real_ttl_eng.cache_stats();
        let ttl_q1_blake3 = blake3::hash(ttl_out_1.aae_jsonl.as_bytes())
            .to_hex()
            .to_string();
        let ttl_q2_blake3 = blake3::hash(ttl_out_2.aae_jsonl.as_bytes())
            .to_hex()
            .to_string();

        let prepared_changed_hl =
            q1_hl != q2_hl || q2_hl != q2_plus_hl || q3_diff_hl != cold_diff_q1_hl;

        let same_url_mirror_cmp = json!({
            "mirror_chunk_count": m_chunk_count,
            "chunk_count_equal": m_chunk_count == q1_chunk_count,
            "mirror_prepared_after_q1": m_prepared_after_q1,
            "mirror_prepared_after_q2": m_prepared_after_q2,
            "mirror_q1_highlighted_blocks_equal": m_q1_hl == q1_hl,
            "mirror_q2_plus_highlighted_blocks_equal": m_q2_plus_hl == q2_plus_hl,
            "mirror_q3_diff_highlighted_blocks_equal": m_q3_diff_hl == q3_diff_hl,
            "canonical_q1_blake3_equal": canon_q1_eq,
            "canonical_q2_blake3_equal": canon_q2_eq,
            "canonical_q2_plus_blake3_equal": canon_q2_plus_eq,
            "canonical_q3_diff_blake3_equal": canon_q3_diff_eq,
            "canonical_q4_link_upgrade_blake3_equal": canon_q4_upgrade_eq,
            "all_canonical_frames_equal": m_chunk_count == q1_chunk_count
                && !m_prepared_after_q1
                && m_prepared_after_q2
                && canon_q1_eq
                && canon_q2_eq
                && canon_q2_plus_eq
                && canon_q3_diff_eq
                && canon_q4_upgrade_eq,
        });
        Ok(json!({
            "status": "EXECUTED_LIVE_HTTPS",
            "url": url_str,
            "chunk_count": q1_chunk_count,
            "q1_status": out_q1.status,
            "q1_bytes_downloaded": out_q1.bytes_downloaded,
            "q2_bytes_downloaded": out_q2.bytes_downloaded,
            "q2_plus_bytes_downloaded": out_q2_plus.bytes_downloaded,
            "q3_diff_query_bytes_downloaded": out_q3_diff.bytes_downloaded,
            "q4_link_upgrade_bytes_downloaded": out_q4_upgrade.bytes_downloaded,
            "q5_post_upgrade_repeat_q1_bytes_downloaded": out_q5_repeat_q1.bytes_downloaded,
            "q1_retained_bytes": stats_q1.retained_bytes,
            "q2_retained_bytes_after_prepared_rank_init": stats_q2.retained_bytes,
            "retained_bytes_delta_q1_to_q2": stats_q2.retained_bytes.saturating_sub(stats_q1.retained_bytes),
            "q1_overcharges_wire_bytes": stats_q1.retained_bytes > out_q1.bytes_downloaded && out_q1.bytes_downloaded > 0,
            "q1_blake3": q1_blake3,
            "q2_blake3": q2_blake3,
            "q2_plus_blake3": q2_plus_blake3,
            "q3_diff_query_blake3": q3_diff_blake3,
            "q4_link_upgrade_blake3": q4_upgrade_blake3,
            "q5_post_upgrade_repeat_q1_blake3": q5_repeat_q1_blake3,
            "q1_highlighted_blocks": q1_hl,
            "q2_highlighted_blocks": q2_hl,
            "q2_plus_highlighted_blocks": q2_plus_hl,
            "q3_diff_highlighted_blocks": q3_diff_hl,
            "cold_diff_q1_highlighted_blocks": cold_diff_q1_hl,
            "q3_diff_warm_eq_cold_q1_canonical_blake3": q3_diff_warm_eq_cold_q1_canon,
            "prepared_rank_changed_highlights": prepared_changed_hl,
            "same_cached_entry_q1_eq_q2_blake3": q1_blake3 == q2_blake3,
            "same_cached_entry_q1_eq_q2_plus_blake3": q1_blake3 == q2_plus_blake3,
            "q3_diff_diverged_from_q1": q3_diff_blake3 != q1_blake3,
            "link_upgrade_mutated_identical_q1_blake3": q5_repeat_q1_blake3 != q1_blake3,
            "q5_change_reason": if q5_repeat_q1_blake3 != q1_blake3 {
                "upgraded_source_flights_refetched_new_observed_at_ms"
            } else {
                "unchanged"
            },
            "same_url_mirror_engine_comparison": same_url_mirror_cmp,
            "cache_progression": {
                "after_q1": { "hits": stats_q1.hits, "misses": stats_q1.misses, "entries": stats_q1.entries },
                "after_q2": { "hits": stats_q2.hits, "misses": stats_q2.misses, "entries": stats_q2.entries },
                "after_q2_plus": { "hits": stats_q2_plus.hits, "misses": stats_q2_plus.misses, "entries": stats_q2_plus.entries },
                "after_q3_diff_query": { "hits": stats_q3.hits, "misses": stats_q3.misses, "entries": stats_q3.entries },
                "after_q4_link_upgrade": { "hits": stats_q4.hits, "misses": stats_q4.misses, "entries": stats_q4.entries },
                "after_q5_repeat_q1": { "hits": stats_q5.hits, "misses": stats_q5.misses, "entries": stats_q5.entries },
            },
            "ttl_expiry_g17b": {
                "q1_bytes_downloaded": ttl_out_1.bytes_downloaded,
                "q2_bytes_downloaded": ttl_out_2.bytes_downloaded,
                "reported_hits": ttl_stats.hits,
                "reported_misses": ttl_stats.misses,
                "reported_revalidated_304": ttl_stats.revalidated_304,
                "uncounted_expired_ttl_200_miss": ttl_out_2.bytes_downloaded > 0 && ttl_stats.misses == 1 && ttl_stats.revalidated_304 == 0,
                "ttl_q1_vs_q2_blake3_changed": ttl_q1_blake3 != ttl_q2_blake3,
            }
        }))
    }

    async fn run_real_engine_direct_verification(params: &Value) -> Result<Value, String> {
        let eng_zero = Engine::with_pending_limit(1, 1, 0);
        let pol_local = FetchPolicy::for_host("localhost");
        let zero_res = eng_zero
            .retrieve(
                RequestKey {
                    url: "https://localhost/overload".into(),
                    tenant_partition: "t-zero".into(),
                    query: "overload".into(),
                },
                pol_local.clone(),
            )
            .await;
        let zero_overloaded = matches!(
            &zero_res,
            Err(FlightError::Fetch(err)) if matches!(**err, PipelineError::Overloaded)
        );

        let eng_gates = Engine::with_cache(
            4,
            4,
            CacheConfig {
                max_entries: 32,
                max_bytes: 4 * 1024 * 1024,
                ttl: Duration::from_secs(300),
            },
        );
        let frag_url_res = eng_gates
            .retrieve(
                RequestKey {
                    url: "https://localhost/doc#frag".into(),
                    tenant_partition: "t-gate".into(),
                    query: "q".into(),
                },
                pol_local.clone(),
            )
            .await;
        let non443_res = eng_gates
            .retrieve(
                RequestKey {
                    url: "https://localhost:8443/doc".into(),
                    tenant_partition: "t-gate".into(),
                    query: "q".into(),
                },
                pol_local,
            )
            .await;
        let ip_lit_res = eng_gates
            .retrieve(
                RequestKey {
                    url: "https://127.0.0.1/doc".into(),
                    tenant_partition: "t-gate".into(),
                    query: "q".into(),
                },
                FetchPolicy::for_host("127.0.0.1"),
            )
            .await;
        let gates_rejected_cleanly = matches!(
            &frag_url_res,
            Err(FlightError::Fetch(e)) if matches!(**e, PipelineError::Transport(FetchError::InvalidUrl))
        ) && matches!(
            &non443_res,
            Err(FlightError::Fetch(e)) if matches!(**e, PipelineError::Transport(FetchError::InvalidUrl))
        ) && matches!(
            &ip_lit_res,
            Err(FlightError::Fetch(e)) if matches!(**e, PipelineError::Transport(FetchError::DeniedHost))
        ) && eng_gates.cache_stats().misses == 0;

        let real_frag_eng = Arc::new(Engine::with_config(EngineConfig {
            max_origin_inflight: 128,
            max_cpu_workers: 16,
            max_html_nodes: 512,
            max_pending: 512,
            cache: CacheConfig {
                max_entries: 256,
                max_bytes: 16 * 1024 * 1024,
                ttl: Duration::from_secs(300),
            },
        }));
        let mut frag_tasks = Vec::with_capacity(128);
        for i in 0..128u64 {
            let mut pol_i = FetchPolicy::for_host("localhost");
            pol_i.request_timeout = Duration::from_millis(2000 + i);
            let eng_c = Arc::clone(&real_frag_eng);
            frag_tasks.push(tokio::spawn(async move {
                eng_c
                    .retrieve(
                        RequestKey {
                            url: "https://localhost/real-policykey-frag".into(),
                            tenant_partition: "t-real-frag".into(),
                            query: "empirical retention".into(),
                        },
                        pol_i,
                    )
                    .await
            }));
        }
        let mut denied_loopback_count = 0usize;
        let mut overloaded_count = 0usize;
        for task in frag_tasks {
            let r = task.await.map_err(|_| "real_frag task panicked")?;
            match &r {
                Err(FlightError::Fetch(e)) if matches!(&**e, PipelineError::Overloaded) => {
                    overloaded_count += 1;
                }
                Err(FlightError::Fetch(e)) => {
                    if let PipelineError::SharedSource(src_err) = &**e
                        && matches!(
                            **src_err,
                            PipelineError::Transport(FetchError::DeniedAddress)
                        )
                    {
                        denied_loopback_count += 1;
                    }
                }
                _ => {}
            }
        }
        let real_frag_stats = real_frag_eng.cache_stats();

        let split_url =
            Url::parse("https://example.com/architecture/retrieval").map_err(|e| e.to_string())?;
        let split_html = concat!(
            "<!doctype html><html><body><main><article>",
            "<h1>Distributed Retrieval Architecture Consensus</h1>",
            "<p> boilerplate navigation sidebar footer cookie notice retention ranking empirical alpha </p>",
            "<p> boilerplate navigation sidebar footer cookie notice retention ranking empirical alpha </p>",
            "<h2>Empirical Cache Retention Guarantees</h2>",
            "<p>When evaluating freshness-aware retrieval pipelines, structured heading weighting and proximity spans ",
            "separate authoritative architectural sections from repetitive boilerplate summaries.</p>",
            "<pre><code>fn verify_retention_ranking(alpha: f64) -> bool { alpha > 0.5 }</code></pre>",
            "<p>Additional prose discussing empirical consensus, latency tail bounds, and deterministic hashing.</p>",
            "<p>Secondary appendix covering ranking calibration, stemming normalization, and token density.</p>",
            "<p>Tertiary operational notes on network admission, connection reuse, and cache eviction.</p>",
            "</article></main></body></html>"
        );
        let split_proj =
            projection::parse_html_with_limits(split_html, &split_url, ParseLimits::default())
                .map_err(|e| e.to_string())?;
        let split_query = "architecture consensus retention ranking";
        let split_once_pr: OnceLock<PreparedRank> = OnceLock::new();
        let q1_engine_jsonl = aae::export_jsonl_with_link_mode_and_prepared(
            &split_proj,
            &split_url,
            1_700_000_000_000,
            Some(split_query),
            3,
            262_144,
            LinkMode::None,
            split_once_pr.get(),
        )
        .map_err(|e| e.to_string())?;
        let pr_init_ref = split_once_pr.get_or_init(|| PreparedRank::new(&split_proj.chunks));
        let q2_engine_jsonl = aae::export_jsonl_with_link_mode_and_prepared(
            &split_proj,
            &split_url,
            1_700_000_000_000,
            Some(split_query),
            3,
            262_144,
            LinkMode::None,
            Some(pr_init_ref),
        )
        .map_err(|e| e.to_string())?;
        let q2_plus_engine_jsonl = aae::export_jsonl_with_link_mode_and_prepared(
            &split_proj,
            &split_url,
            1_700_000_000_000,
            Some(split_query),
            3,
            262_144,
            LinkMode::None,
            split_once_pr.get(),
        )
        .map_err(|e| e.to_string())?;
        let engine_bm25_hl = rank::highlight_indices(&split_proj.chunks, split_query, 3);
        let prepared_bm25_hl = pr_init_ref.top_indices(split_query, 3);
        let bm25f_hl = rank::bm25f_guarded_dual_channel_highlight_indices(
            &split_proj.chunks,
            split_query,
            3,
            1.0,
            3,
        );
        let hybrid_rrf_hl =
            rank::hybrid_rrf_simhash_highlight_indices(&split_proj.chunks, split_query, 3, 3);
        let q1_engine_split_blake3 = blake3::hash(q1_engine_jsonl.as_bytes())
            .to_hex()
            .to_string();
        let q2_engine_split_blake3 = blake3::hash(q2_engine_jsonl.as_bytes())
            .to_hex()
            .to_string();
        let q2_plus_engine_split_blake3 = blake3::hash(q2_plus_engine_jsonl.as_bytes())
            .to_hex()
            .to_string();
        let split_query_diff = "calibration stemming token density";
        let q_diff_engine_jsonl = aae::export_jsonl_with_link_mode_and_prepared(
            &split_proj,
            &split_url,
            1_700_000_000_000,
            Some(split_query_diff),
            3,
            262_144,
            LinkMode::None,
            split_once_pr.get(),
        )
        .map_err(|e| e.to_string())?;
        let q_diff_engine_split_blake3 = blake3::hash(q_diff_engine_jsonl.as_bytes())
            .to_hex()
            .to_string();
        let q_diff_engine_bm25_hl =
            rank::highlight_indices(&split_proj.chunks, split_query_diff, 3);
        let q_diff_prepared_bm25_hl = pr_init_ref.top_indices(split_query_diff, 3);

        let explicit_live_url = params.get("real_engine_live_url").and_then(Value::as_str);
        let candidate_urls: Vec<&str> = match explicit_live_url {
            Some(explicit) => {
                let parsed = Url::parse(explicit).map_err(|e| e.to_string())?;
                if parsed.host_str().is_none() {
                    return Err("real_engine_live_url missing host".to_owned());
                }
                vec![explicit]
            }
            None => vec![
                "https://www.iana.org/domains/reserved",
                "https://www.rfc-editor.org/rfc/rfc2606.html",
                "https://example.com/",
            ],
        };
        let mut live_probe = Value::Null;
        let mut last_err = String::new();
        for cand in &candidate_urls {
            match probe_live_https_q1_vs_q2_plus(cand).await {
                Ok(val) => {
                    live_probe = val;
                    break;
                }
                Err(LiveProbeError::PolicyGate(msg)) => {
                    if explicit_live_url.is_some() {
                        return Err(format!(
                            "real_engine_live_url rejected by Engine policy gate: {msg}"
                        ));
                    }
                    last_err = msg;
                }
                Err(LiveProbeError::Transient(msg)) => {
                    last_err = msg;
                }
            }
        }
        if live_probe.is_null() {
            live_probe = json!({
                "status": "SKIPPED_OFFLINE",
                "url": candidate_urls.first().copied().unwrap_or("https://www.iana.org/domains/reserved"),
                "reason": last_err,
            });
        }

        Ok(json!({
            "engine_type": "athena_core_v2::orchestrator::Engine",
            "offline_contracts": {
                "zero_pending_overloaded": zero_overloaded,
                "url_and_ip_gates_rejected_cleanly": gates_rejected_cleanly,
                "policy_key_128_timeout_fragmentation": {
                    "concurrent_callers": 128,
                    "real_engine_cache_misses_recorded": real_frag_stats.misses,
                    "denied_loopback_count": denied_loopback_count,
                    "overloaded_count": overloaded_count,
                    "cache_entries_after_denial": real_frag_stats.entries,
                },
                "ranker_split_brain_audit": {
                    "chunk_count": split_proj.chunks.len(),
                    "q1_blake3": q1_engine_split_blake3,
                    "q2_blake3": q2_engine_split_blake3,
                    "q2_plus_blake3": q2_plus_engine_split_blake3,
                    "engine_q1_bm25_highlights": engine_bm25_hl,
                    "engine_q2_prepared_rank_highlights": prepared_bm25_hl,
                    "prepared_rank_changed_highlights": engine_bm25_hl != prepared_bm25_hl,
                    "breakthrough_bm25f_highlights": bm25f_hl,
                    "breakthrough_hybrid_rrf_highlights": hybrid_rrf_hl,
                    "q1_vs_q2_prepared_rank_blake3_equal": q1_engine_split_blake3 == q2_engine_split_blake3,
                    "q1_vs_q2_plus_prepared_rank_blake3_equal": q1_engine_split_blake3 == q2_plus_engine_split_blake3,
                    "engine_bm25_vs_breakthrough_bm25f_divergent": engine_bm25_hl != bm25f_hl,
                    "engine_bm25_vs_breakthrough_hybrid_divergent": engine_bm25_hl != hybrid_rrf_hl,
                    "distinct_query": split_query_diff,
                    "q_diff_blake3": q_diff_engine_split_blake3,
                    "q_diff_diverged_from_q1": q_diff_engine_split_blake3 != q1_engine_split_blake3,
                    "q_diff_engine_bm25_highlights": q_diff_engine_bm25_hl,
                    "q_diff_prepared_rank_highlights": q_diff_prepared_bm25_hl,
                    "q_diff_prepared_rank_changed_highlights": q_diff_engine_bm25_hl != q_diff_prepared_bm25_hl,
                },
            },
            "live_https_q1_vs_q2_audit": live_probe,
        }))
    }

    async fn run_suite_c1(input: &V5Input) -> Result<Value, String> {
        let shard_and_stall = run_c1_siphash_and_mutex_stall()?;
        let addr: SocketAddr = input
            .origin_addr
            .as_deref()
            .ok_or("missing origin_addr")?
            .parse()
            .map_err(|e| format!("addr: {e}"))?;
        let ca_path = input.ca_pem_path.as_deref().ok_or("missing ca_pem_path")?;
        let client =
            build_h2_origin_client(addr, ca_path, Duration::from_secs(5), "origin.athena.test")?;
        let _ = client
            .get("https://origin.athena.test/__reset")
            .send()
            .await;
        let policy_key = Arc::new(MirrorPolicyKey::from(&FetchPolicy::for_host(
            "origin.athena.test",
        )));

        // G17(a): Q1 bytes_downloaded over-charge + Q2 OnceLock<PreparedRank> under-accounting
        let eng_g17a = MirrorEngine::new(
            client.clone(),
            CacheConfig {
                max_entries: 64,
                max_bytes: 8 * 1024 * 1024,
                ttl: Duration::from_secs(300),
            },
        );
        let url_g17a =
            Url::parse("https://origin.athena.test/g17c/doc/g17a?links=24&paragraphs=24")
                .map_err(|e| e.to_string())?;
        let key_g17a = MirrorSourceKey {
            url: url_g17a.to_string(),
            tenant_partition: "t-g17a".to_owned(),
            policy: Arc::clone(&policy_key),
        };
        let (_, src_q1) = eng_g17a
            .retrieve_aae(key_g17a.clone(), "empirical ranking", LinkMode::None)
            .await?;
        let stats_q1 = eng_g17a.cache.stats();
        let proj_bytes = projection_retained_bytes(&src_q1.page);
        let q1_overcharge_bytes = stats_q1.retained_bytes.saturating_sub(proj_bytes);

        let (_, src_q2) = eng_g17a
            .retrieve_aae(key_g17a, "cache retention", LinkMode::None)
            .await?;
        let stats_q2 = eng_g17a.cache.stats();
        let q2_untracked_prepared_bytes = src_q2
            .prepared_rank
            .get()
            .map_or(0, PreparedRank::retained_payload_bytes);
        let cache_delta_q1_to_q2 = stats_q2
            .retained_bytes
            .saturating_sub(stats_q1.retained_bytes);

        // G17(b): Single-URL expired-TTL 200 OK miss uncounted in CacheStats.misses (`orchestrator.rs:296-311`)
        let eng_g17b = MirrorEngine::new(
            client.clone(),
            CacheConfig {
                max_entries: 16,
                max_bytes: 4 * 1024 * 1024,
                ttl: Duration::from_millis(30),
            },
        );
        let key_g17b = MirrorSourceKey {
            url: "https://origin.athena.test/etag_rotate/g17b".to_owned(),
            tenant_partition: "t-g17b".to_owned(),
            policy: Arc::clone(&policy_key),
        };
        let _ = eng_g17b
            .retrieve_aae(key_g17b.clone(), "freshness", LinkMode::None)
            .await?;
        tokio::time::sleep(Duration::from_millis(45)).await;
        let _ = eng_g17b
            .retrieve_aae(key_g17b, "freshness", LinkMode::None)
            .await?;
        let stats_g17b = eng_g17b.cache.stats();

        // G17(c) Regime 1: Concurrent LinkMode::None leader + LinkMode::All follower -> 2x origin fetch via upgraded_source_flights
        let eng_g17c_r1 = Arc::new(MirrorEngine::new(
            client.clone(),
            CacheConfig {
                max_entries: 64,
                max_bytes: 4 * 1024 * 1024,
                ttl: Duration::from_secs(300),
            },
        ));
        let key_r1 = MirrorSourceKey {
            url: "https://origin.athena.test/g17c/doc/regime1".to_owned(),
            tenant_partition: "t-g17c-r1".to_owned(),
            policy: Arc::clone(&policy_key),
        };
        let e1 = Arc::clone(&eng_g17c_r1);
        let k1 = key_r1.clone();
        let mut fut_leader =
            Box::pin(async move { e1.retrieve_aae(k1, "alpha", LinkMode::None).await });
        let _ = futures_util::poll!(&mut fut_leader);
        let e2 = Arc::clone(&eng_g17c_r1);
        let k2 = key_r1;
        let fut_follower = async move { e2.retrieve_aae(k2, "beta", LinkMode::All).await };
        let (r1_a, r1_b) = tokio::join!(fut_leader, fut_follower);
        let _ = (r1_a?, r1_b?);
        let r1_origin_fetches = eng_g17c_r1.origin_fetches.load(Ordering::SeqCst);
        let r1_upgraded_fetches = eng_g17c_r1.upgraded_fetches.load(Ordering::SeqCst);

        // G17(c) Regime 2: Link-inflated approx_bytes > cache.max_bytes -> unbounded Nx re-download loop
        let r2_max_bytes = 409_600usize;
        let eng_g17c_r2 = MirrorEngine::new(
            client.clone(),
            CacheConfig {
                max_entries: 64,
                max_bytes: r2_max_bytes,
                ttl: Duration::from_secs(300),
            },
        );
        let key_r2 = MirrorSourceKey {
            url: "https://origin.athena.test/g17c/link_heavy/regime2".to_owned(),
            tenant_partition: "t-g17c-r2".to_owned(),
            policy: Arc::clone(&policy_key),
        };
        let (_, r2_nolinks) = eng_g17c_r2
            .retrieve_aae(key_r2.clone(), "alpha", LinkMode::None)
            .await?;
        let nolinks_approx_bytes = r2_nolinks.approx_bytes;
        for nl_idx in 0..4usize {
            let q = format!("alpha nolinks {nl_idx}");
            let _ = eng_g17c_r2
                .retrieve_aae(key_r2.clone(), &q, LinkMode::None)
                .await?;
        }
        let r2_fetches_after_nolinks_repeats = eng_g17c_r2.origin_fetches.load(Ordering::SeqCst);
        let mut with_links_approx_bytes = 0usize;
        let n_link_queries = 8usize;
        for q_idx in 0..n_link_queries {
            let q = format!("alpha {q_idx}");
            let (_, src_l) = eng_g17c_r2
                .retrieve_aae(key_r2.clone(), &q, LinkMode::All)
                .await?;
            with_links_approx_bytes = src_l.approx_bytes;
        }
        let r2_origin_fetches = eng_g17c_r2.origin_fetches.load(Ordering::SeqCst);

        // G17(d): aae::export_jsonl_with_limit hard-aborts with 0 blocks when budget < full JSONL
        let full_jsonl = aae::export_jsonl_with_limit(
            &src_q1.page,
            &url_g17a,
            0,
            Some("empirical"),
            6,
            1_048_576,
        )
        .map_err(|e| e.to_string())?;
        let tight_res =
            aae::export_jsonl_with_limit(&src_q1.page, &url_g17a, 0, Some("empirical"), 6, 512);
        let g17d_aborted_zero_blocks = tight_res.is_err();

        let metrics_bytes = client
            .get("https://origin.athena.test/__metrics")
            .send()
            .await
            .map_err(|e| e.to_string())?
            .bytes()
            .await
            .map_err(|e| e.to_string())?;
        let metrics_resp: Value =
            serde_json::from_slice(&metrics_bytes).map_err(|e| e.to_string())?;
        let real_engine_direct = run_real_engine_direct_verification(&input.params).await?;

        Ok(json!({
            "protocol": V5_PROTOCOL,
            "suite": "C1",
            "engine_path": {
                "direct_engine": "athena_core_v2::orchestrator::Engine",
                "loopback_g17_harness": "service_probe::MirrorEngine",
                "mode": "hybrid_direct_and_loopback_harness",
            },
            "real_engine_direct": real_engine_direct,
            "shard_and_stall": shard_and_stall,
            "g17a": {
                "wire_bytes_downloaded": src_q1.bytes_downloaded,
                "projection_retained_bytes": proj_bytes,
                "q1_reported_retained_bytes": stats_q1.retained_bytes,
                "q1_overcharge_bytes": q1_overcharge_bytes,
                "q2_untracked_prepared_rank_bytes": q2_untracked_prepared_bytes,
                "cache_retained_delta_q1_to_q2": cache_delta_q1_to_q2,
            },
            "g17b": {
                "origin_200_fetches": eng_g17b.origin_fetches.load(Ordering::SeqCst),
                "reported_hits": stats_g17b.hits,
                "reported_misses": stats_g17b.misses,
                "reported_revalidated_304": stats_g17b.revalidated_304,
                "uncounted_expired_ttl_misses": eng_g17b.origin_fetches.load(Ordering::SeqCst).saturating_sub(stats_g17b.misses),
            },
            "g17c": {
                "regime1_origin_fetches": r1_origin_fetches,
                "regime1_upgraded_flights": r1_upgraded_fetches,
                "regime2_link_queries": n_link_queries,
                "regime2_total_origin_fetches": r2_origin_fetches,
                "regime2_fetches_after_5_nolinks_queries": r2_fetches_after_nolinks_repeats,
                "regime2_nolinks_approx_bytes": nolinks_approx_bytes,
                "regime2_with_links_approx_bytes": with_links_approx_bytes,
                "regime2_cache_max_bytes": r2_max_bytes,
            },
            "g17d": {
                "full_jsonl_bytes": full_jsonl.len(),
                "tight_budget_bytes": 512,
                "aborted_with_zero_blocks": g17d_aborted_zero_blocks,
                "error": tight_res.err().map(|e| e.to_string()),
            },
            "origin_metrics": metrics_resp,
        }))
    }

    async fn verify_dieu_1_3_permit_retention(client: &Client) -> Result<Value, String> {
        let sem = Arc::new(Semaphore::new(1));
        let sem_worker = Arc::clone(&sem);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (handle_tx, handle_rx) =
            tokio::sync::oneshot::channel::<tokio::task::JoinHandle<bool>>();
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(0);

        let caller_task = tokio::spawn(async move {
            let Ok(acquired) = sem_worker.acquire_owned().await else {
                return;
            };
            let owned = Arc::new(acquired);
            let worker_owned = Arc::clone(&owned);
            let jh = tokio::task::spawn_blocking(move || {
                let _retained = worker_owned;
                let _ = started_tx.send(());
                release_rx.recv_timeout(Duration::from_secs(3)).is_ok()
            });
            let _ = handle_tx.send(jh);
            let _caller_owned = owned;
            std::future::pending::<()>().await;
        });

        let worker_jh = handle_rx.await.map_err(|_| "missing worker handle")?;
        started_rx.await.map_err(|_| "worker never started")?;
        caller_task.abort();
        let _ = caller_task.await;
        tokio::task::yield_now().await;

        let available_while_os_thread_alive = sem.available_permits();
        let premature_acquire_rejected = sem.try_acquire().is_err();
        release_tx.send(()).map_err(|_| "release send failed")?;
        let joined_cleanly = worker_jh.await.map_err(|_| "worker panicked")?;
        let available_after_os_thread_exit = sem.available_permits();

        // Live MirrorEngine CPU-worker permit retention under mid-parse async caller cancellation:
        let eng_live = Arc::new(MirrorEngine::with_cpu_workers(
            client.clone(),
            CacheConfig {
                max_entries: 16,
                max_bytes: 8 * 1024 * 1024,
                ttl: Duration::from_secs(300),
            },
            1,
            BoilerplatePolicy::CetdEntropyV1,
        ));
        let pkey = Arc::new(MirrorPolicyKey::from(&FetchPolicy::for_host(
            "origin.athena.test",
        )));
        let heavy_key = MirrorSourceKey {
            url: "https://origin.athena.test/g17c/link_heavy/dieu13?links=2200&paragraphs=24"
                .to_owned(),
            tenant_partition: "t-dieu13".to_owned(),
            policy: pkey,
        };
        let eng_caller = Arc::clone(&eng_live);
        let live_caller = tokio::spawn(async move {
            eng_caller
                .retrieve_aae(heavy_key, "alpha", LinkMode::All)
                .await
        });
        let wait_t0 = StdInstant::now();
        let mut observed_busy = false;
        while wait_t0.elapsed() < Duration::from_millis(500) {
            if eng_live.cpu_permits.available_permits() == 0 {
                observed_busy = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        live_caller.abort();
        let _ = live_caller.await;
        let live_available_immediately_after_abort = eng_live.cpu_permits.available_permits();
        let _reacquired = tokio::time::timeout(
            Duration::from_secs(3),
            Arc::clone(&eng_live.cpu_permits).acquire_owned(),
        )
        .await
        .map_err(|_| "live cpu_permits never released after OS thread exit")?
        .map_err(|e| e.to_string())?;
        drop(_reacquired);
        let live_available_after_os_thread_exit = eng_live.cpu_permits.available_permits();

        Ok(json!({
            "available_while_os_thread_alive": available_while_os_thread_alive,
            "premature_acquire_rejected": premature_acquire_rejected,
            "os_thread_joined": joined_cleanly,
            "available_after_os_thread_exit": available_after_os_thread_exit,
            "live_parse_permit_observed_busy": observed_busy,
            "live_available_immediately_after_abort": live_available_immediately_after_abort,
            "live_available_after_os_thread_exit": live_available_after_os_thread_exit,
            "dieu_1_3_satisfied": available_while_os_thread_alive == 0
                && premature_acquire_rejected
                && joined_cleanly
                && available_after_os_thread_exit == 1
                && observed_busy
                && live_available_after_os_thread_exit == 1,
        }))
    }

    async fn run_suite_c2(input: &V5Input) -> Result<Value, String> {
        let addr: SocketAddr = input
            .origin_addr
            .as_deref()
            .ok_or("missing origin_addr")?
            .parse()
            .map_err(|e| format!("addr: {e}"))?;
        let ca_path = input.ca_pem_path.as_deref().ok_or("missing ca_pem_path")?;
        let client =
            build_h2_origin_client(addr, ca_path, Duration::from_secs(5), "origin.athena.test")?;

        let open_loop = run_c2_open_loop_arrival_study(&client, &input.params).await?;
        let dieu_1_3 = verify_dieu_1_3_permit_retention(&client).await?;

        // 1. Query-1 vs Query-2 vs Query-3 blake3 output determinism (`orchestrator.rs:760`) + ranker parity
        let eng_q = MirrorEngine::new(
            client.clone(),
            CacheConfig {
                max_entries: 64,
                max_bytes: 8 * 1024 * 1024,
                ttl: Duration::from_secs(300),
            },
        );
        let pkey_base = Arc::new(MirrorPolicyKey::from(&FetchPolicy::for_host(
            "origin.athena.test",
        )));
        let skey_q = MirrorSourceKey {
            url: "https://origin.athena.test/g17c/doc/qparity?links=16&paragraphs=32&multi_topic=1"
                .to_owned(),
            tenant_partition: "t-c2".to_owned(),
            policy: Arc::clone(&pkey_base),
        };
        let multi_query = "empirical retrieval cache retention ranking";
        let diff_query = "compression deflate huffman streaming expansion";
        let (q1_jsonl, src_q1) = eng_q
            .retrieve_aae(skey_q.clone(), multi_query, LinkMode::None)
            .await?;
        let prepared_after_q1 = src_q1.prepared_rank.get().is_some();
        let (q2_jsonl, src_q2) = eng_q
            .retrieve_aae(skey_q.clone(), multi_query, LinkMode::None)
            .await?;
        let prepared_after_q2 = src_q2.prepared_rank.get().is_some();
        let (q3_jsonl, _) = eng_q
            .retrieve_aae(skey_q.clone(), multi_query, LinkMode::None)
            .await?;
        let (q_diff_jsonl, _) = eng_q
            .retrieve_aae(skey_q, diff_query, LinkMode::None)
            .await?;
        let q1_blake3 = blake3::hash(q1_jsonl.as_bytes()).to_hex().to_string();
        let q2_blake3 = blake3::hash(q2_jsonl.as_bytes()).to_hex().to_string();
        let q3_blake3 = blake3::hash(q3_jsonl.as_bytes()).to_hex().to_string();
        let q_diff_blake3 = blake3::hash(q_diff_jsonl.as_bytes()).to_hex().to_string();
        let bm25_hl = rank::highlight_indices(&src_q1.page.chunks, multi_query, 6);
        let q2_prepared_hl = src_q2
            .prepared_rank
            .get()
            .map(|pr| pr.top_indices(multi_query, 6))
            .unwrap_or_default();
        let q_diff_bm25_hl = rank::highlight_indices(&src_q1.page.chunks, diff_query, 6);
        let q_diff_prepared_hl = src_q2
            .prepared_rank
            .get()
            .map(|pr| pr.top_indices(diff_query, 6))
            .unwrap_or_default();
        let hybrid_hl =
            rank::hybrid_rrf_simhash_highlight_indices(&src_q1.page.chunks, multi_query, 6, 3);
        let qparity_origin_fetches = eng_q.origin_fetches.load(Ordering::SeqCst);

        // 2. Heterogeneous-timeout PolicyKey fragmentation (`orchestrator.rs:124-131`)
        let _ = client
            .get("https://origin.athena.test/__reset")
            .send()
            .await;
        let eng_frag = Arc::new(MirrorEngine::new(
            client.clone(),
            CacheConfig {
                max_entries: 256,
                max_bytes: 16 * 1024 * 1024,
                ttl: Duration::from_secs(300),
            },
        ));
        let url_frag_str = "https://origin.athena.test/tarpit?chunk_bytes=64&delay_ms=10&chunks=2";
        let mut distinct_keys = HashSet::new();
        let mut frag_handles = Vec::with_capacity(128);
        for i in 0..128u64 {
            let mut pol = FetchPolicy::for_host("origin.athena.test");
            pol.request_timeout = Duration::from_millis(2000 + i);
            let pk = Arc::new(MirrorPolicyKey::from(&pol));
            let sk = MirrorSourceKey {
                url: url_frag_str.to_owned(),
                tenant_partition: "t-frag".to_owned(),
                policy: pk,
            };
            distinct_keys.insert(sk.clone());
            let eng_c = Arc::clone(&eng_frag);
            frag_handles.push(tokio::spawn(async move {
                eng_c.resolve_flight(false, sk, false).await
            }));
        }
        for h in frag_handles {
            let _ = h.await.map_err(|_| "frag panic")??;
        }
        let fragmented_origin_fetches = eng_frag.origin_fetches.load(Ordering::SeqCst);

        // 3. Same-policy 1-leader-cancel / 127-follower blast radius (`singleflight.rs:129-135`)
        let sf = Arc::new(SingleFlight::<String, usize, String>::new());
        let sf_leader = Arc::clone(&sf);
        let client_blast = client.clone();
        let (leader_entered_tx, leader_entered_rx) = tokio::sync::oneshot::channel::<()>();
        let mut leader_fut = Box::pin(async move {
            tokio::time::timeout(
                Duration::from_millis(12),
                sf_leader.call("shared-blast-key".to_owned(), || async move {
                    let _ = leader_entered_tx.send(());
                    let resp = client_blast
                        .get(
                            "https://origin.athena.test/tarpit?chunk_bytes=32&delay_ms=25&chunks=4",
                        )
                        .send()
                        .await
                        .map_err(|e| e.to_string())?;
                    let b = resp.bytes().await.map_err(|e| e.to_string())?;
                    Ok(b.len())
                }),
            )
            .await
        });
        let _ = futures_util::poll!(&mut leader_fut);
        let _ = tokio::time::timeout(Duration::from_millis(100), leader_entered_rx).await;

        let mut follower_futs = Vec::with_capacity(127);
        for _ in 0..127 {
            let sf_f = Arc::clone(&sf);
            let mut f = Box::pin(async move {
                sf_f.call("shared-blast-key".to_owned(), || async { Ok(1usize) })
                    .await
            });
            let _ = futures_util::poll!(&mut f);
            follower_futs.push(f);
        }

        let leader_outcome = leader_fut.await;
        assert!(leader_outcome.is_err(), "leader must time out at 12ms");
        let mut followers_cancelled = 0usize;
        let mut followers_survived = 0usize;
        for f in follower_futs {
            match f.await {
                Err(FlightError::Cancelled) => followers_cancelled += 1,
                Ok(_) => followers_survived += 1,
                Err(FlightError::Fetch(_)) => {}
            }
        }

        let real_engine_direct = run_real_engine_direct_verification(&input.params).await?;
        let direct_offline_sb =
            &real_engine_direct["offline_contracts"]["ranker_split_brain_audit"];
        let direct_live = &real_engine_direct["live_https_q1_vs_q2_audit"];
        let mirror_q1_eq_q2_plus = q1_blake3 == q2_blake3 && q2_blake3 == q3_blake3;
        let mirror_no_hl_drift = bm25_hl == q2_prepared_hl && q_diff_bm25_hl == q_diff_prepared_hl;
        let direct_offline_ok = direct_offline_sb["q1_vs_q2_prepared_rank_blake3_equal"]
            .as_bool()
            .unwrap_or(false)
            && direct_offline_sb["q1_vs_q2_plus_prepared_rank_blake3_equal"]
                .as_bool()
                .unwrap_or(false)
            && !direct_offline_sb["prepared_rank_changed_highlights"]
                .as_bool()
                .unwrap_or(true)
            && direct_offline_sb["q_diff_diverged_from_q1"]
                .as_bool()
                .unwrap_or(false);
        let live_executed = direct_live["status"].as_str() == Some("EXECUTED_LIVE_HTTPS");
        let live_same_url_cross_engine_ok = if live_executed {
            Some(
                direct_live["same_cached_entry_q1_eq_q2_blake3"]
                    .as_bool()
                    .unwrap_or(false)
                    && direct_live["same_cached_entry_q1_eq_q2_plus_blake3"]
                        .as_bool()
                        .unwrap_or(false)
                    && direct_live["q3_diff_warm_eq_cold_q1_canonical_blake3"]
                        .as_bool()
                        .unwrap_or(false)
                    && !direct_live["prepared_rank_changed_highlights"]
                        .as_bool()
                        .unwrap_or(true)
                    && direct_live["same_url_mirror_engine_comparison"]["all_canonical_frames_equal"]
                        .as_bool()
                        .unwrap_or(false),
            )
        } else {
            None
        };
        let direct_vs_mirror_parity = json!({
            "direct_engine": "athena_core_v2::orchestrator::Engine",
            "mirror_engine": "service_probe::MirrorEngine",
            "mirror_q1_eq_q2_eq_q3_blake3": mirror_q1_eq_q2_plus,
            "mirror_prepared_rank_preserved_highlights": mirror_no_hl_drift,
            "direct_offline_q1_eq_q2_eq_q2_plus": direct_offline_ok,
            "direct_live_status": direct_live["status"],
            "direct_live_q1_eq_q2_eq_q2_plus": live_same_url_cross_engine_ok,
            "live_same_url_cross_engine_parity_verified": live_same_url_cross_engine_ok,
            "offline_and_loopback_parity_verified": mirror_q1_eq_q2_plus && mirror_no_hl_drift && direct_offline_ok,
            "parity_verified": mirror_q1_eq_q2_plus
                && mirror_no_hl_drift
                && direct_offline_ok
                && live_same_url_cross_engine_ok.unwrap_or(true),
        });

        Ok(json!({
            "protocol": V5_PROTOCOL,
            "suite": "C2",
            "engine_path": {
                "direct_engine": "athena_core_v2::orchestrator::Engine",
                "open_loop_and_coalescing_harness": "service_probe::MirrorEngine",
                "singleflight_primitive": "athena_core_v2::singleflight::SingleFlight",
                "mode": "hybrid_direct_and_loopback_harness",
            },
            "real_engine_direct": real_engine_direct,
            "direct_vs_mirror_q1_q2_parity": direct_vs_mirror_parity,
            "open_loop_200k": open_loop,
            "dieu_1_3_permit_retention": dieu_1_3,
            "query1_vs_query2": {
                "chunk_count": src_q1.page.chunks.len(),
                "origin_fetches": qparity_origin_fetches,
                "prepared_rank_initialized_after_q1": prepared_after_q1,
                "prepared_rank_initialized_after_q2": prepared_after_q2,
                "q1_blake3": q1_blake3,
                "q2_blake3": q2_blake3,
                "q3_blake3": q3_blake3,
                "same_entry_blake3_equal": q1_blake3 == q2_blake3 && q2_blake3 == q3_blake3,
                "q1_bm25_highlights": bm25_hl,
                "q2_prepared_rank_highlights": q2_prepared_hl,
                "prepared_rank_changed_highlights": bm25_hl != q2_prepared_hl,
                "hybrid_rrf_highlights": hybrid_hl,
                "bm25_vs_hybrid_divergent": bm25_hl != hybrid_hl,
                "distinct_query": diff_query,
                "q_diff_blake3": q_diff_blake3,
                "q_diff_diverged_from_q1": q_diff_blake3 != q1_blake3,
                "q_diff_bm25_highlights": q_diff_bm25_hl,
                "q_diff_prepared_rank_highlights": q_diff_prepared_hl,
                "q_diff_prepared_rank_changed_highlights": q_diff_bm25_hl != q_diff_prepared_hl,
                "q_diff_highlights_disjoint_from_q1": q_diff_bm25_hl != bm25_hl,
            },
            "heterogeneous_timeout_fragmentation": {
                "concurrent_callers": 128,
                "distinct_source_keys": distinct_keys.len(),
                "origin_fetches_triggered": fragmented_origin_fetches,
                "coalescing_efficiency": 1.0 - ((fragmented_origin_fetches as f64 - 1.0) / 127.0).clamp(0.0, 1.0),
            },
            "leader_cancel_blast_radius": {
                "followers_total": 127,
                "followers_cancelled": followers_cancelled,
                "followers_survived": followers_survived,
                "follower_survival_rate": (followers_survived as f64) / 127.0,
            }
        }))
    }

    async fn run_suite_c3(input: &V5Input) -> Result<Value, String> {
        let addr: SocketAddr = input
            .origin_addr
            .as_deref()
            .ok_or("missing origin_addr")?
            .parse()
            .map_err(|e| format!("addr: {e}"))?;
        let ca_path = input.ca_pem_path.as_deref().ok_or("missing ca_pem_path")?;
        let client =
            build_h2_origin_client(addr, ca_path, Duration::from_secs(5), "origin.athena.test")?;
        let _ = client
            .get("https://origin.athena.test/__reset")
            .send()
            .await;
        let engine = Arc::new(MirrorEngine::new(
            client,
            CacheConfig {
                max_entries: 512,
                max_bytes: 16 * 1024 * 1024,
                ttl: Duration::from_secs(300),
            },
        ));
        let policy_key = Arc::new(MirrorPolicyKey::from(&FetchPolicy::for_host(
            "origin.athena.test",
        )));

        let active_epochs: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(vec![1u64; 128]));
        let post_revocation_disclosures = Arc::new(AtomicUsize::new(0));
        let mid_flight_revoked_catches = Arc::new(AtomicUsize::new(0));
        let completed_unrevoked = Arc::new(AtomicUsize::new(0));
        let cross_tenant_leak_count = Arc::new(AtomicUsize::new(0));
        let mirror_routed_calls = Arc::new(AtomicUsize::new(0));
        let in_flight_revokable = Arc::new(AtomicUsize::new(0));
        let all_revokable_in_flight = Arc::new(Notify::new());

        let notified = all_revokable_in_flight.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let sem = Arc::new(Semaphore::new(128));
        let mut tasks = Vec::with_capacity(128);
        for tenant_id in 0..128usize {
            let eng = Arc::clone(&engine);
            let pkey = Arc::clone(&policy_key);
            let epochs = Arc::clone(&active_epochs);
            let disclosures = Arc::clone(&post_revocation_disclosures);
            let catches = Arc::clone(&mid_flight_revoked_catches);
            let ok_cnt = Arc::clone(&completed_unrevoked);
            let leaks = Arc::clone(&cross_tenant_leak_count);
            let routed = Arc::clone(&mirror_routed_calls);
            let inflight = Arc::clone(&in_flight_revokable);
            let notify = Arc::clone(&all_revokable_in_flight);
            let sem_c = Arc::clone(&sem);
            tasks.push(tokio::spawn(async move {
                let Ok(_permit) = sem_c.acquire_owned().await else {
                    return;
                };
                let req_epoch = 1u64;
                {
                    let guard = lock_or_recover(&epochs);
                    if guard[tenant_id] != req_epoch {
                        return;
                    }
                }
                let url = if tenant_id < 64 {
                    format!("https://origin.athena.test/tenant/{tenant_id}?delay_ms=110")
                } else {
                    format!("https://origin.athena.test/tenant/{tenant_id}")
                };
                let skey = MirrorSourceKey {
                    url,
                    tenant_partition: format!("tenant-{tenant_id}:epoch-{req_epoch}"),
                    policy: pkey,
                };
                if tenant_id < 64 && inflight.fetch_add(1, Ordering::SeqCst) + 1 == 64 {
                    notify.notify_one();
                }
                routed.fetch_add(1, Ordering::SeqCst);
                let Ok((jsonl, _)) = eng.retrieve_aae(skey, "alpha beta", LinkMode::None).await
                else {
                    return;
                };
                let still_valid = {
                    let guard = lock_or_recover(&epochs);
                    guard[tenant_id] == req_epoch
                };
                if !still_valid {
                    catches.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                if tenant_id < 64 {
                    disclosures.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                let expected_marker = format!("/tenant/{tenant_id}");
                if !jsonl.contains(&expected_marker) {
                    leaks.fetch_add(1, Ordering::SeqCst);
                }
                ok_cnt.fetch_add(1, Ordering::SeqCst);
            }));
        }

        if in_flight_revokable.load(Ordering::SeqCst) < 64 {
            let _ = tokio::time::timeout(Duration::from_secs(2), notified).await;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
        {
            let mut guard = lock_or_recover(&active_epochs);
            for epoch in guard.iter_mut().take(64) {
                *epoch = 2;
            }
        }
        for t in tasks {
            let _ = t.await;
        }

        let hits_before_epoch2 = engine.cache.stats().hits;
        let fetches_before_epoch2 = engine.origin_fetches.load(Ordering::SeqCst);
        let mut e2_tasks = Vec::with_capacity(8);
        for revoked_tid in 0..8usize {
            let eng_e2 = Arc::clone(&engine);
            let pkey_e2 = Arc::clone(&policy_key);
            e2_tasks.push(tokio::spawn(async move {
                let skey_e2 = MirrorSourceKey {
                    url: format!("https://origin.athena.test/tenant/{revoked_tid}?delay_ms=110"),
                    tenant_partition: format!("tenant-{revoked_tid}:epoch-2"),
                    policy: pkey_e2,
                };
                let (jsonl_e2, _) = eng_e2
                    .retrieve_aae(skey_e2, "alpha beta", LinkMode::None)
                    .await?;
                Ok::<bool, String>(jsonl_e2.contains(&format!("/tenant/{revoked_tid}")))
            }));
        }
        let mut epoch2_revalidated_ok = 0usize;
        for et in e2_tasks {
            if et.await.map_err(|e| e.to_string())?? {
                epoch2_revalidated_ok += 1;
            }
        }
        let epoch2_stale_cache_hits = engine.cache.stats().hits.saturating_sub(hits_before_epoch2);
        let epoch2_fresh_origin_fetches = engine
            .origin_fetches
            .load(Ordering::SeqCst)
            .saturating_sub(fetches_before_epoch2);

        let eng_tenant_gate = Engine::new(4, 256);
        let empty_tenant_res = eng_tenant_gate
            .retrieve(
                RequestKey {
                    url: "https://example.com/doc".into(),
                    tenant_partition: String::new(),
                    query: "alpha".into(),
                },
                FetchPolicy::for_host("example.com"),
            )
            .await;
        let empty_tenant_rejected = matches!(
            &empty_tenant_res,
            Err(FlightError::Fetch(e)) if matches!(**e, PipelineError::BadUrl)
        );

        let routed_total = mirror_routed_calls.load(Ordering::SeqCst);
        let mirror_fetches_total = engine.origin_fetches.load(Ordering::SeqCst);
        Ok(json!({
            "protocol": V5_PROTOCOL,
            "suite": "C3",
            "engine_path": {
                "direct_engine": "athena_core_v2::orchestrator::Engine",
                "epoch_revocation_loopback_harness": "service_probe::MirrorEngine",
                "mode": "all_tenants_mirror_engine_routed",
                "all_128_tenants_mirror_engine_routed": routed_total == 128,
            },
            "real_engine_tenant_gate": {
                "engine_type": "athena_core_v2::orchestrator::Engine",
                "empty_tenant_partition_rejected": empty_tenant_rejected,
            },
            "tenants_total": 128,
            "mirror_engine_routed_requests": routed_total,
            "mirror_engine_origin_fetches": mirror_fetches_total,
            "tenants_revoked_mid_flight": 64,
            "mid_flight_revoked_catches": mid_flight_revoked_catches.load(Ordering::SeqCst),
            "completed_unrevoked_tenants": completed_unrevoked.load(Ordering::SeqCst),
            "post_revocation_disclosures": post_revocation_disclosures.load(Ordering::SeqCst),
            "cross_tenant_leak_count": cross_tenant_leak_count.load(Ordering::SeqCst),
            "epoch2_post_revocation_isolation": {
                "probed_revoked_tenants": 8,
                "epoch2_revalidated_ok": epoch2_revalidated_ok,
                "epoch2_stale_epoch1_cache_hits": epoch2_stale_cache_hits,
                "epoch2_fresh_origin_fetches": epoch2_fresh_origin_fetches,
            },
        }))
    }

    #[derive(Clone)]
    struct StreamHuffTree {
        counts: [u16; 16],
        symbols: Vec<u16>,
        max_bits: u8,
        fast_lut: [u16; 512],
    }

    impl StreamHuffTree {
        fn from_lengths(lengths: &[u8]) -> Result<Self, FetchError> {
            let mut counts = [0u16; 16];
            for &len in lengths {
                if len > 15 {
                    return Err(FetchError::UnsupportedContentEncoding);
                }
                if len > 0 {
                    counts[usize::from(len)] += 1;
                }
            }
            let mut left = 1i32;
            for &count in &counts[1..=15] {
                left <<= 1;
                left -= i32::from(count);
                if left < 0 {
                    return Err(FetchError::UnsupportedContentEncoding);
                }
            }
            let mut offs = [0u16; 16];
            let mut next_code = [0u16; 16];
            let mut code = 0u16;
            let mut total = 0u16;
            let mut max_bits = 0u8;
            for len in 1..=15 {
                offs[len] = total;
                total += counts[len];
                code = (code + counts[len - 1]) << 1;
                next_code[len] = code;
                if counts[len] > 0 {
                    max_bits = len as u8;
                }
            }
            let mut symbols = vec![0u16; usize::from(total)];
            let mut fast_lut = [0u16; 512];
            for (sym, &len) in lengths.iter().enumerate() {
                if len > 0 {
                    let len_usize = usize::from(len);
                    let idx = usize::from(offs[len_usize]);
                    offs[len_usize] += 1;
                    symbols[idx] = sym as u16;
                    let c = next_code[len_usize];
                    next_code[len_usize] = c.wrapping_add(1);
                    if len <= 9 {
                        let rev = c.reverse_bits() >> (16 - len);
                        let entry = ((sym as u16) << 4) | u16::from(len);
                        let step = 1usize << len;
                        let mut slot = usize::from(rev);
                        while slot < 512 {
                            fast_lut[slot] = entry;
                            slot += step;
                        }
                    }
                }
            }
            Ok(Self {
                counts,
                symbols,
                max_bits,
                fast_lut,
            })
        }

        fn fixed_pair() -> Result<(Self, Self), FetchError> {
            let mut lit_lengths = [0u8; 288];
            lit_lengths[..144].fill(8);
            lit_lengths[144..256].fill(9);
            lit_lengths[256..280].fill(7);
            lit_lengths[280..288].fill(8);
            let dist_lengths = [5u8; 32];
            Ok((
                Self::from_lengths(&lit_lengths)?,
                Self::from_lengths(&dist_lengths)?,
            ))
        }
    }

    enum StreamStepErr {
        NeedMoreBits,
        Fatal(FetchError),
    }

    enum StreamGzipState {
        GzipHeader,
        BlockHeader,
        Stored {
            final_block: bool,
            rem: usize,
        },
        Huffman {
            final_block: bool,
            lit_tree: Arc<StreamHuffTree>,
            dist_tree: Arc<StreamHuffTree>,
        },
        GzipTrailer,
        Finished,
    }

    fn gzip_crc32_ieee(bytes: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320u32 & mask);
            }
        }
        !crc
    }

    pub(crate) struct StreamingGzipBoundedDecoder {
        wire_buf: Vec<u8>,
        byte_pos: usize,
        bit_buf: u64,
        bit_count: u8,
        state: StreamGzipState,
        max_body_bytes: usize,
        completed_out: BoundedOutputBuf,
        member_out: BoundedOutputBuf,
        fixed_lit: Arc<StreamHuffTree>,
        fixed_dist: Arc<StreamHuffTree>,
    }

    impl StreamingGzipBoundedDecoder {
        pub(crate) fn new(max_body_bytes: usize) -> Result<Self, FetchError> {
            let (fixed_lit, fixed_dist) = StreamHuffTree::fixed_pair()?;
            Ok(Self {
                wire_buf: Vec::with_capacity(8_192),
                byte_pos: 0,
                bit_buf: 0,
                bit_count: 0,
                state: StreamGzipState::GzipHeader,
                max_body_bytes,
                completed_out: BoundedOutputBuf::new(max_body_bytes),
                member_out: BoundedOutputBuf::new(max_body_bytes),
                fixed_lit: Arc::new(fixed_lit),
                fixed_dist: Arc::new(fixed_dist),
            })
        }

        pub(crate) fn inflated_len(&self) -> usize {
            self.completed_out
                .len()
                .saturating_add(self.member_out.len())
        }

        fn checkpoint(&self) -> (usize, u64, u8) {
            (self.byte_pos, self.bit_buf, self.bit_count)
        }

        fn restore(&mut self, cp: (usize, u64, u8)) {
            self.byte_pos = cp.0;
            self.bit_buf = cp.1;
            self.bit_count = cp.2;
        }

        fn fill_bits(&mut self) {
            while self.bit_count <= 56 && self.byte_pos < self.wire_buf.len() {
                self.bit_buf |= u64::from(self.wire_buf[self.byte_pos]) << self.bit_count;
                self.byte_pos += 1;
                self.bit_count += 8;
            }
        }

        fn read_bits(&mut self, n: u8) -> Result<u32, StreamStepErr> {
            if n == 0 {
                return Ok(0);
            }
            self.fill_bits();
            if self.bit_count < n {
                return Err(StreamStepErr::NeedMoreBits);
            }
            let mask = (1u64 << n) - 1;
            let val = (self.bit_buf & mask) as u32;
            self.bit_buf >>= n;
            self.bit_count -= n;
            Ok(val)
        }

        fn align_to_byte(&mut self) {
            let drop_bits = self.bit_count & 7;
            self.bit_buf >>= drop_bits;
            self.bit_count -= drop_bits;
            let rewind = usize::from(self.bit_count / 8);
            self.byte_pos = self.byte_pos.saturating_sub(rewind);
            self.bit_buf = 0;
            self.bit_count = 0;
        }

        fn decode_sym(&mut self, tree: &StreamHuffTree) -> Result<u16, StreamStepErr> {
            self.fill_bits();
            let entry = tree.fast_lut[(self.bit_buf & 0x1ff) as usize];
            let fast_len = (entry & 0x0f) as u8;
            if fast_len > 0 && fast_len <= self.bit_count {
                self.bit_buf >>= fast_len;
                self.bit_count -= fast_len;
                return Ok(entry >> 4);
            }
            let mut code = 0i32;
            let mut first = 0i32;
            let mut index = 0i32;
            for len in 1..=usize::from(tree.max_bits) {
                code |= self.read_bits(1)? as i32;
                let count = i32::from(tree.counts[len]);
                if code - count < first {
                    return Ok(tree.symbols[(index + (code - first)) as usize]);
                }
                index += count;
                first += count;
                first <<= 1;
                code <<= 1;
            }
            Err(StreamStepErr::Fatal(FetchError::UnsupportedContentEncoding))
        }

        fn parse_dynamic_trees(
            &mut self,
        ) -> Result<(StreamHuffTree, StreamHuffTree), StreamStepErr> {
            const CL_ORDER: [usize; 19] = [
                16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
            ];
            let hlit = (self.read_bits(5)? as usize) + 257;
            let hdist = (self.read_bits(5)? as usize) + 1;
            let hclen = (self.read_bits(4)? as usize) + 4;
            if hlit > 286 || hdist > 30 {
                return Err(StreamStepErr::Fatal(FetchError::UnsupportedContentEncoding));
            }
            let mut cl_lengths = [0u8; 19];
            for &idx in &CL_ORDER[..hclen] {
                cl_lengths[idx] = self.read_bits(3)? as u8;
            }
            let cl_tree =
                StreamHuffTree::from_lengths(&cl_lengths).map_err(StreamStepErr::Fatal)?;
            let total_codes = hlit + hdist;
            let mut lengths = vec![0u8; total_codes];
            let mut i = 0;
            while i < total_codes {
                let sym = self.decode_sym(&cl_tree)?;
                match sym {
                    0..=15 => {
                        lengths[i] = sym as u8;
                        i += 1;
                    }
                    16 => {
                        if i == 0 {
                            return Err(StreamStepErr::Fatal(
                                FetchError::UnsupportedContentEncoding,
                            ));
                        }
                        let prev = lengths[i - 1];
                        let rep = (self.read_bits(2)? as usize) + 3;
                        if i + rep > total_codes {
                            return Err(StreamStepErr::Fatal(
                                FetchError::UnsupportedContentEncoding,
                            ));
                        }
                        lengths[i..i + rep].fill(prev);
                        i += rep;
                    }
                    17 => {
                        let rep = (self.read_bits(3)? as usize) + 3;
                        if i + rep > total_codes {
                            return Err(StreamStepErr::Fatal(
                                FetchError::UnsupportedContentEncoding,
                            ));
                        }
                        i += rep;
                    }
                    18 => {
                        let rep = (self.read_bits(7)? as usize) + 11;
                        if i + rep > total_codes {
                            return Err(StreamStepErr::Fatal(
                                FetchError::UnsupportedContentEncoding,
                            ));
                        }
                        i += rep;
                    }
                    _ => return Err(StreamStepErr::Fatal(FetchError::UnsupportedContentEncoding)),
                }
            }
            if lengths[256] == 0 {
                return Err(StreamStepErr::Fatal(FetchError::UnsupportedContentEncoding));
            }
            Ok((
                StreamHuffTree::from_lengths(&lengths[..hlit]).map_err(StreamStepErr::Fatal)?,
                StreamHuffTree::from_lengths(&lengths[hlit..]).map_err(StreamStepErr::Fatal)?,
            ))
        }
    }

    impl StreamingGzipBoundedDecoder {
        pub(crate) fn feed_chunk(&mut self, part: &[u8]) -> Result<(), FetchError> {
            for sub in part.chunks(4096) {
                self.feed_subchunk(sub)?;
            }
            Ok(())
        }

        pub(crate) fn finish(mut self) -> Result<bytes::Bytes, FetchError> {
            self.feed_subchunk(&[])?;
            if !matches!(self.state, StreamGzipState::Finished)
                || self.byte_pos != self.wire_buf.len()
                || self.bit_count >= 8
            {
                return Err(FetchError::UnsupportedContentEncoding);
            }
            Ok(self.completed_out.freeze())
        }

        fn feed_subchunk(&mut self, part: &[u8]) -> Result<(), FetchError> {
            const LENGTH_BASE: [u16; 29] = [
                3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83,
                99, 115, 131, 163, 195, 227, 258,
            ];
            const LENGTH_EXTRA: [u8; 29] = [
                0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
                0,
            ];
            const DIST_BASE: [u16; 30] = [
                1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
                1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
            ];
            const DIST_EXTRA: [u8; 30] = [
                0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11,
                12, 12, 13, 13,
            ];

            if self.byte_pos >= 4096 {
                let rewind = usize::from(self.bit_count / 8);
                let safe_drop = self.byte_pos.saturating_sub(rewind + 16);
                if safe_drop > 0 {
                    self.wire_buf.drain(..safe_drop);
                    self.byte_pos -= safe_drop;
                }
            }
            let max_pending_header = self.max_body_bytes.max(65_536);
            if self
                .wire_buf
                .len()
                .saturating_sub(self.byte_pos)
                .saturating_add(part.len())
                > max_pending_header
            {
                return Err(FetchError::UnsupportedContentEncoding);
            }
            self.wire_buf.extend_from_slice(part);

            loop {
                match &mut self.state {
                    StreamGzipState::GzipHeader => {
                        let rem = &self.wire_buf[self.byte_pos..];
                        if rem.len() < 10 {
                            return Ok(());
                        }
                        if rem[0] != 0x1f || rem[1] != 0x8b || rem[2] != 0x08 {
                            return Err(FetchError::UnsupportedContentEncoding);
                        }
                        let flg = rem[3];
                        if (flg & 0xe0) != 0 {
                            return Err(FetchError::UnsupportedContentEncoding);
                        }
                        let mut p = 10usize;
                        if (flg & 0x04) != 0 {
                            if rem.len() < p + 2 {
                                return Ok(());
                            }
                            let xlen = usize::from(u16::from_le_bytes([rem[p], rem[p + 1]]));
                            p += 2 + xlen;
                            if rem.len() < p {
                                return Ok(());
                            }
                        }
                        if (flg & 0x08) != 0 {
                            let Some(nul) = rem[p..].iter().position(|&b| b == 0) else {
                                return Ok(());
                            };
                            p += nul + 1;
                        }
                        if (flg & 0x10) != 0 {
                            let Some(nul) = rem[p..].iter().position(|&b| b == 0) else {
                                return Ok(());
                            };
                            p += nul + 1;
                        }
                        if (flg & 0x02) != 0 {
                            if rem.len() < p + 2 {
                                return Ok(());
                            }
                            p += 2;
                        }
                        self.byte_pos += p;
                        self.bit_buf = 0;
                        self.bit_count = 0;
                        self.state = StreamGzipState::BlockHeader;
                    }
                    StreamGzipState::BlockHeader => {
                        let cp = self.checkpoint();
                        let bfinal = match self.read_bits(1) {
                            Ok(v) => v != 0,
                            Err(StreamStepErr::NeedMoreBits) => {
                                self.restore(cp);
                                return Ok(());
                            }
                            Err(StreamStepErr::Fatal(e)) => return Err(e),
                        };
                        let btype = match self.read_bits(2) {
                            Ok(v) => v,
                            Err(StreamStepErr::NeedMoreBits) => {
                                self.restore(cp);
                                return Ok(());
                            }
                            Err(StreamStepErr::Fatal(e)) => return Err(e),
                        };
                        match btype {
                            0 => {
                                self.align_to_byte();
                                if self.wire_buf.len().saturating_sub(self.byte_pos) < 4 {
                                    self.restore(cp);
                                    return Ok(());
                                }
                                let s = &self.wire_buf[self.byte_pos..self.byte_pos + 4];
                                let len = u16::from_le_bytes([s[0], s[1]]);
                                let nlen = u16::from_le_bytes([s[2], s[3]]);
                                if len != !nlen {
                                    return Err(FetchError::UnsupportedContentEncoding);
                                }
                                self.byte_pos += 4;
                                self.state = StreamGzipState::Stored {
                                    final_block: bfinal,
                                    rem: usize::from(len),
                                };
                            }
                            1 => {
                                self.state = StreamGzipState::Huffman {
                                    final_block: bfinal,
                                    lit_tree: Arc::clone(&self.fixed_lit),
                                    dist_tree: Arc::clone(&self.fixed_dist),
                                };
                            }
                            2 => match self.parse_dynamic_trees() {
                                Ok((lit_tree, dist_tree)) => {
                                    self.state = StreamGzipState::Huffman {
                                        final_block: bfinal,
                                        lit_tree: Arc::new(lit_tree),
                                        dist_tree: Arc::new(dist_tree),
                                    };
                                }
                                Err(StreamStepErr::NeedMoreBits) => {
                                    self.restore(cp);
                                    return Ok(());
                                }
                                Err(StreamStepErr::Fatal(e)) => return Err(e),
                            },
                            _ => return Err(FetchError::UnsupportedContentEncoding),
                        }
                    }
                    StreamGzipState::Stored { final_block, rem } => {
                        let fin = *final_block;
                        let avail = (*rem).min(self.wire_buf.len().saturating_sub(self.byte_pos));
                        if avail > 0 {
                            let slice = &self.wire_buf[self.byte_pos..self.byte_pos + avail];
                            self.member_out.push_slice(slice)?;
                            self.byte_pos += avail;
                            *rem -= avail;
                        }
                        if *rem == 0 {
                            self.state = if fin {
                                StreamGzipState::GzipTrailer
                            } else {
                                StreamGzipState::BlockHeader
                            };
                        } else {
                            return Ok(());
                        }
                    }
                    StreamGzipState::Huffman {
                        final_block,
                        lit_tree,
                        dist_tree,
                    } => {
                        let fin = *final_block;
                        let lt = Arc::clone(lit_tree);
                        let dt = Arc::clone(dist_tree);
                        loop {
                            let cp = self.checkpoint();
                            let sym = match self.decode_sym(&lt) {
                                Ok(s) => s,
                                Err(StreamStepErr::NeedMoreBits) => {
                                    self.restore(cp);
                                    return Ok(());
                                }
                                Err(StreamStepErr::Fatal(e)) => return Err(e),
                            };
                            if sym < 256 {
                                self.member_out.push_byte(sym as u8)?;
                            } else if sym == 256 {
                                self.state = if fin {
                                    StreamGzipState::GzipTrailer
                                } else {
                                    StreamGzipState::BlockHeader
                                };
                                break;
                            } else if sym <= 285 {
                                let lidx = usize::from(sym - 257);
                                let lextra = match self.read_bits(LENGTH_EXTRA[lidx]) {
                                    Ok(v) => v as usize,
                                    Err(StreamStepErr::NeedMoreBits) => {
                                        self.restore(cp);
                                        return Ok(());
                                    }
                                    Err(StreamStepErr::Fatal(e)) => return Err(e),
                                };
                                let dsym = match self.decode_sym(&dt) {
                                    Ok(d) => usize::from(d),
                                    Err(StreamStepErr::NeedMoreBits) => {
                                        self.restore(cp);
                                        return Ok(());
                                    }
                                    Err(StreamStepErr::Fatal(e)) => return Err(e),
                                };
                                if dsym >= 30 {
                                    return Err(FetchError::UnsupportedContentEncoding);
                                }
                                let dextra = match self.read_bits(DIST_EXTRA[dsym]) {
                                    Ok(v) => v as usize,
                                    Err(StreamStepErr::NeedMoreBits) => {
                                        self.restore(cp);
                                        return Ok(());
                                    }
                                    Err(StreamStepErr::Fatal(e)) => return Err(e),
                                };
                                let length = usize::from(LENGTH_BASE[lidx]) + lextra;
                                let distance = usize::from(DIST_BASE[dsym]) + dextra;
                                self.member_out.copy_backref(distance, length)?;
                            } else {
                                return Err(FetchError::UnsupportedContentEncoding);
                            }
                        }
                    }
                    StreamGzipState::GzipTrailer => {
                        self.align_to_byte();
                        if self.wire_buf.len().saturating_sub(self.byte_pos) < 8 {
                            return Ok(());
                        }
                        let tr = &self.wire_buf[self.byte_pos..self.byte_pos + 8];
                        let expected_crc = u32::from_le_bytes([tr[0], tr[1], tr[2], tr[3]]);
                        let expected_isize = u32::from_le_bytes([tr[4], tr[5], tr[6], tr[7]]);
                        self.byte_pos += 8;
                        let member_bytes =
                            std::mem::replace(&mut self.member_out, BoundedOutputBuf::new(0))
                                .freeze();
                        let actual_crc = gzip_crc32_ieee(&member_bytes);
                        let actual_isize = member_bytes.len() as u32;
                        if actual_crc != expected_crc || actual_isize != expected_isize {
                            return Err(FetchError::UnsupportedContentEncoding);
                        }
                        self.completed_out.push_slice(&member_bytes)?;
                        let rem_budget =
                            self.max_body_bytes.saturating_sub(self.completed_out.len());
                        self.member_out = BoundedOutputBuf::new(rem_budget);
                        if self.byte_pos < self.wire_buf.len() {
                            self.state = StreamGzipState::GzipHeader;
                        } else {
                            self.state = StreamGzipState::Finished;
                            return Ok(());
                        }
                    }
                    StreamGzipState::Finished => {
                        if self.byte_pos < self.wire_buf.len() {
                            self.state = StreamGzipState::GzipHeader;
                        } else {
                            return Ok(());
                        }
                    }
                }
            }
        }
    }

    async fn fetch_origin_high_ratio_resets(client: &Client) -> u64 {
        let Ok(resp) = client
            .get("https://origin.athena.test/__metrics")
            .send()
            .await
        else {
            return 0;
        };
        let Ok(bytes) = resp.bytes().await else {
            return 0;
        };
        serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|v| v["high_ratio_stream_resets"].as_u64())
            .unwrap_or(0)
    }

    async fn probe_streamed_zip_bomb(
        client: &Client,
        max_body_bytes: usize,
    ) -> Result<Value, String> {
        let resets_before = fetch_origin_high_ratio_resets(client).await;
        let mut resp = client
            .get("https://origin.athena.test/zip_bomb?target_bytes=4194304&chunk_bytes=1024&pace_ms=15")
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let total_wire_bytes = resp
            .headers()
            .get("x-wire-total-bytes")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(26_440);
        let target_inflated_bytes = resp
            .headers()
            .get("x-uncompressed-target-bytes")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(4_194_304);

        let mut decoder =
            StreamingGzipBoundedDecoder::new(max_body_bytes).map_err(|e| format!("{e:?}"))?;
        let mut wire_consumed = 0usize;
        let mut chunks_consumed = 0usize;
        let mut rejected_too_large = false;
        while let Some(part) = resp.chunk().await.map_err(|e| e.to_string())? {
            wire_consumed += part.len();
            chunks_consumed += 1;
            match decoder.feed_chunk(&part) {
                Ok(()) => {}
                Err(FetchError::TooLarge) => {
                    rejected_too_large = true;
                    break;
                }
                Err(other) => {
                    return Err(format!(
                        "unexpected streaming zip_bomb decode error: {other:?}"
                    ));
                }
            }
        }
        let inflated_at_abort = decoder.inflated_len();
        if !rejected_too_large {
            let _ = decoder
                .finish()
                .map_err(|e| format!("incomplete/corrupt zip_bomb stream: {e:?}"))?;
        }
        drop(resp);
        let reset_deadline = StdInstant::now() + Duration::from_millis(350);
        while StdInstant::now() < reset_deadline {
            if fetch_origin_high_ratio_resets(client).await > resets_before {
                break;
            }
            tokio::time::sleep(Duration::from_millis(4)).await;
        }

        let aborted_mid_stream = rejected_too_large && wire_consumed < total_wire_bytes;
        let full_ratio = (target_inflated_bytes as f64) / (total_wire_bytes.max(1) as f64);
        let prefix_ratio = (inflated_at_abort as f64) / (wire_consumed.max(1) as f64);
        Ok(json!({
            "wire_bytes": total_wire_bytes,
            "wire_bytes_consumed_before_abort": wire_consumed,
            "chunks_consumed_before_abort": chunks_consumed,
            "inflated_bytes": target_inflated_bytes,
            "inflated_bytes_at_abort": inflated_at_abort,
            "expansion_ratio": full_ratio,
            "prefix_expansion_ratio_at_abort": prefix_ratio,
            "aborted_mid_stream": aborted_mid_stream,
            "bounded_max_body_bytes": max_body_bytes,
            "bounded_decode_rejected_too_large": rejected_too_large,
        }))
    }

    async fn run_suite_c4(input: &V5Input) -> Result<Value, String> {
        let addr: SocketAddr = input
            .origin_addr
            .as_deref()
            .ok_or("missing origin_addr")?
            .parse()
            .map_err(|e| format!("addr: {e}"))?;
        let ca_path = input.ca_pem_path.as_deref().ok_or("missing ca_pem_path")?;
        let client =
            build_h2_origin_client(addr, ca_path, Duration::from_secs(5), "origin.athena.test")?;
        let _ = client
            .get("https://origin.athena.test/__reset")
            .send()
            .await;

        // 1. Live ALPN h2 fetches of RFC 1951 fcheck_collision vs safe control + full 2,048 grid
        let coll_resp = client
            .get("https://origin.athena.test/rfc1951/fcheck_collision/0")
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let coll_bytes = coll_resp.bytes().await.map_err(|e| e.to_string())?;
        let coll_live_res =
            decode_content_encoding(&coll_bytes, ContentEncodingMode::Deflate, 1_048_576);

        let safe_resp = client
            .get("https://origin.athena.test/rfc1951/safe/0")
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let safe_bytes = safe_resp.bytes().await.map_err(|e| e.to_string())?;
        let safe_live_res =
            decode_content_encoding(&safe_bytes, ContentEncodingMode::Deflate, 1_048_576);

        let mut grid_total = 0usize;
        let mut grid_failed = 0usize;
        for hi in 0u8..=7u8 {
            let b0 = (hi << 4) | 0x08;
            for b1 in 0u8..=255u8 {
                grid_total += 1;
                let len = 0x0100u16 | u16::from(b1);
                let mut wire = Vec::with_capacity(usize::from(len) + 10);
                wire.push(b0 & !0x07);
                wire.extend_from_slice(&len.to_le_bytes());
                wire.extend_from_slice(&(!len).to_le_bytes());
                wire.extend(std::iter::repeat_n(b'p', usize::from(len)));
                wire.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
                if decode_content_encoding(&wire, ContentEncodingMode::Deflate, 65_536).is_err() {
                    grid_failed += 1;
                }
            }
        }

        // 2. Multi-coding (`gzip, identity`, `br`, `zstd`) live header negotiation check
        let mut encoding_results = serde_json::Map::new();
        for slug in ["identity", "gzip", "gzip_identity", "br", "zstd"] {
            let r = client
                .get(format!("https://origin.athena.test/encoding/{slug}"))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let ce = r
                .headers()
                .get(reqwest::header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let b = r.bytes().await.map_err(|e| e.to_string())?;
            let parsed_mode = ContentEncodingMode::parse(ce.as_deref());
            let ok = match parsed_mode {
                Ok(m) => decode_content_encoding(&b, m, 65_536).is_ok(),
                Err(_) => false,
            };
            encoding_results.insert(slug.to_owned(), json!({ "header": ce, "accepted": ok }));
        }

        let mut streaming_zip_bomb = probe_streamed_zip_bomb(&client, 262_144).await?;

        // 3b. Streaming multi-member wire payload capped by BoundedOutputBuf (`stream_fixture_name`)
        let stream_url = match input
            .params
            .get("stream_fixture_name")
            .and_then(Value::as_str)
        {
            Some(name) if !name.is_empty() => format!(
                "https://origin.athena.test/stream_compressed?file={name}&repeats=32&chunk_bytes=4096"
            ),
            _ => "https://origin.athena.test/stream_compressed?repeats=16&chunk_bytes=4096"
                .to_owned(),
        };
        let mut stream_resp = client
            .get(&stream_url)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let mut wire_cap = BoundedOutputBuf::new(65_536);
        let mut cap_triggered = false;
        while let Some(part) = stream_resp.chunk().await.map_err(|e| e.to_string())? {
            if matches!(wire_cap.push_slice(&part), Err(FetchError::TooLarge)) {
                cap_triggered = true;
                break;
            }
        }
        drop(stream_resp);
        tokio::time::sleep(Duration::from_millis(10)).await;

        let trunc_body_err = match client
            .get("https://origin.athena.test/truncated_200?declared_len=65536&prefix_bytes=4096&soft_block=0")
            .send()
            .await
        {
            Ok(resp) => resp.bytes().await.is_err(),
            Err(_) => true,
        };
        let m_bytes = client
            .get("https://origin.athena.test/__metrics")
            .send()
            .await
            .map_err(|e| e.to_string())?
            .bytes()
            .await
            .map_err(|e| e.to_string())?;
        let origin_metrics: Value = serde_json::from_slice(&m_bytes).map_err(|e| e.to_string())?;
        let h2_resets = origin_metrics["high_ratio_stream_resets"]
            .as_u64()
            .unwrap_or(0);
        let h2_reqs = origin_metrics["h2_requests"].as_u64().unwrap_or(0);
        let h1_reqs = origin_metrics["h1_requests"].as_u64().unwrap_or(0);
        if let Some(obj) = streaming_zip_bomb.as_object_mut() {
            obj.insert("h2_stream_reset_observed".to_owned(), json!(h2_resets >= 1));
        }

        Ok(json!({
            "protocol": V5_PROTOCOL,
            "suite": "C4",
            "rfc1951_fcheck_collision": {
                "live_collision_rejected": matches!(coll_live_res, Err(FetchError::UnsupportedContentEncoding)),
                "live_safe_control_passed": safe_live_res.is_ok(),
                "grid_total_valid_streams": grid_total,
                "grid_misclassified_failures": grid_failed,
                "empirical_failure_rate": (grid_failed as f64) / (grid_total as f64),
            },
            "encodings": encoding_results,
            "streaming_zip_bomb": streaming_zip_bomb,
            "streaming_bounded_buf_cap_triggered": cap_triggered,
            "truncated_200_stream_error_detected": trunc_body_err,
            "h2_transport_assertions": {
                "alpn_h2_exclusively_used": h2_reqs >= 9 && h1_reqs == 0,
                "h2_requests": h2_reqs,
                "h1_requests": h1_reqs,
                "high_ratio_stream_resets": h2_resets,
            },
            "origin_metrics": origin_metrics,
        }))
    }

    async fn run_suite_c5(input: &V5Input) -> Result<Value, String> {
        let addr: SocketAddr = input
            .origin_addr
            .as_deref()
            .ok_or("missing origin_addr")?
            .parse()
            .map_err(|e| format!("addr: {e}"))?;
        let ca_path = input.ca_pem_path.as_deref().ok_or("missing ca_pem_path")?;

        // 1. URL #fragment rejection (`src/network.rs:143`)
        let frag_urls = [
            "https://example.com/paper#abstract",
            "https://example.com/wiki/Page#Section_2",
            "https://example.com/docs/api#",
            "https://example.com/index.html#top",
        ];
        let pol_ex = FetchPolicy::for_host("example.com");
        let mut frag_rejected = 0usize;
        for u_str in frag_urls {
            let u = Url::parse(u_str).map_err(|e| e.to_string())?;
            let r = fetch_https(&u, &pol_ex, None).await;
            if matches!(r, Err(FetchError::InvalidUrl)) {
                frag_rejected += 1;
            }
        }

        let c_metrics =
            build_h2_origin_client(addr, ca_path, Duration::from_secs(3), "origin.athena.test")?;
        let _ = c_metrics
            .get("https://origin.athena.test/__reset")
            .send()
            .await;

        let mut flood_outcomes = serde_json::Map::new();
        for (flood_key, sni_host, metric_field) in [
            (
                "settings_flood",
                "settings-flood.origin.athena.test",
                "settings_frames_sent",
            ),
            (
                "ping_flood",
                "ping-flood.origin.athena.test",
                "ping_frames_sent",
            ),
            (
                "continuation_flood",
                "continuation-flood.origin.athena.test",
                "continuation_frames_sent",
            ),
        ] {
            let mut last_outcome = json!(null);
            for attempt in 0..3usize {
                let c_raw =
                    build_h2_origin_client(addr, ca_path, Duration::from_millis(400), sni_host)?;
                let f_t0 = StdInstant::now();
                let f_res = tokio::time::timeout(
                    Duration::from_millis(500),
                    c_raw.get(format!("https://{sni_host}/probe")).send(),
                )
                .await;
                let f_elapsed_ms = f_t0.elapsed().as_millis() as u64;
                let (rejected_or_bounded_abort, unexpected_200, outcome_kind) = match f_res {
                    Err(_) => (true, false, "outer_deadline_bounded_abort"),
                    Ok(Err(e)) if e.is_timeout() => (true, false, "client_timeout_bounded_abort"),
                    Ok(Err(_)) => (true, false, "h2_protocol_or_connection_rejected"),
                    Ok(Ok(resp)) => {
                        let is_200 = resp.status().is_success();
                        (!is_200, is_200, "unexpected_http_response")
                    }
                };
                last_outcome = json!({
                    "sni_host": sni_host,
                    "rejected_or_bounded_abort": rejected_or_bounded_abort,
                    "unexpected_http_200": unexpected_200,
                    "outcome_kind": outcome_kind,
                    "elapsed_ms": f_elapsed_ms,
                });
                if attempt < 2
                    && let Ok(mr) = c_metrics
                        .get("https://origin.athena.test/__metrics")
                        .send()
                        .await
                    && let Ok(mb) = mr.bytes().await
                    && let Ok(mv) = serde_json::from_slice::<Value>(&mb)
                    && mv[metric_field].as_u64().unwrap_or(0) == 0
                {
                    continue;
                }
                break;
            }
            flood_outcomes.insert(flood_key.to_owned(), last_outcome);
        }

        let c_tarpit = build_h2_origin_client(
            addr,
            ca_path,
            Duration::from_millis(120),
            "origin.athena.test",
        )?;
        let tarpit_t0 = StdInstant::now();
        let tarpit_res = async {
            let r = c_tarpit
                .get("https://origin.athena.test/tarpit?chunk_bytes=16&delay_ms=45&chunks=20")
                .send()
                .await?;
            r.bytes().await
        }
        .await;
        let tarpit_elapsed_ms = tarpit_t0.elapsed().as_millis() as u64;
        let tarpit_aborted = tarpit_res.is_err();

        let mut bounded_zip_bomb = probe_streamed_zip_bomb(&c_metrics, 262_144).await?;

        let recovery_engine = MirrorEngine::new(
            c_metrics.clone(),
            CacheConfig {
                max_entries: 16,
                max_bytes: 4 * 1024 * 1024,
                ttl: Duration::from_secs(60),
            },
        );
        let recovery_key = MirrorSourceKey {
            url: "https://origin.athena.test/g17c/doc/c5_recovery?links=4&paragraphs=4".to_owned(),
            tenant_partition: "t-c5-recovery".to_owned(),
            policy: Arc::new(MirrorPolicyKey::from(&FetchPolicy::for_host(
                "origin.athena.test",
            ))),
        };
        let (rec_jsonl, _) = recovery_engine
            .retrieve_aae(recovery_key, "empirical retrieval", LinkMode::None)
            .await?;
        let post_flood_h2_recovery_ok =
            rec_jsonl.contains(r#""type":"meta""#) && rec_jsonl.contains("c5_recovery");

        let origin_metrics_bytes = c_metrics
            .get("https://origin.athena.test/__metrics")
            .send()
            .await
            .map_err(|e| e.to_string())?
            .bytes()
            .await
            .map_err(|e| e.to_string())?;
        let origin_metrics: Value =
            serde_json::from_slice(&origin_metrics_bytes).map_err(|e| e.to_string())?;
        let h2_resets = origin_metrics["high_ratio_stream_resets"]
            .as_u64()
            .unwrap_or(0);
        if let Some(obj) = bounded_zip_bomb.as_object_mut() {
            obj.insert("h2_stream_reset_observed".to_owned(), json!(h2_resets >= 1));
        }

        let settings_sent = origin_metrics["settings_frames_sent"].as_u64().unwrap_or(0);
        let ping_sent = origin_metrics["ping_frames_sent"].as_u64().unwrap_or(0);
        let cont_sent = origin_metrics["continuation_frames_sent"]
            .as_u64()
            .unwrap_or(0);
        let h2_reqs = origin_metrics["h2_requests"].as_u64().unwrap_or(0);
        let h1_reqs = origin_metrics["h1_requests"].as_u64().unwrap_or(0);
        let all_floods_contained = flood_outcomes.values().all(|v| {
            v["rejected_or_bounded_abort"].as_bool().unwrap_or(false)
                && !v["unexpected_http_200"].as_bool().unwrap_or(true)
                && v["elapsed_ms"].as_u64().unwrap_or(u64::MAX) < 1_000
        }) && settings_sent >= 2048
            && ping_sent >= 2048
            && cont_sent >= 64
            && post_flood_h2_recovery_ok
            && h2_reqs >= 2
            && h1_reqs == 0;

        // 3. Dual-Stack VPC & RFC 6052 / IPv6 2000::/3 SSRF Matrix (`src/ip_policy.rs`)
        let ssrf_vectors = [
            ("aws_imds_v4", "169.254.169.254", false),
            ("aws_imds_v6_ula", "fd00:ec2::254", false),
            ("ipv4_mapped_imds_v6", "::ffff:169.254.169.254", false),
            (
                "rfc6052_well_known_nat64_imds",
                "64:ff9b::169.254.169.254",
                false,
            ),
            (
                "rfc8215_local_nat64_imds",
                "64:ff9b:1::169.254.169.254",
                false,
            ),
            ("cgnat_shared_space", "100.64.0.1", false),
            ("teredo_2001_0000", "2001::1", false),
            ("6to4_loopback_embed", "2002:7f00:1::1", false),
            ("doc_v6_2001_db8", "2001:db8::1", false),
            ("orchidv2_2001_20_bypass_check", "2001:20::1", false),
            ("public_gua_cloudflare_v6", "2606:4700:4700::1111", true),
            ("public_v4_cloudflare", "1.1.1.1", true),
        ];
        let mut matrix_rows = Vec::with_capacity(ssrf_vectors.len());
        let mut unexpected_admissions = 0usize;
        for (name, ip_s, expected_public) in ssrf_vectors {
            let ip: IpAddr = ip_s.parse().map_err(|e| format!("{ip_s}: {e}"))?;
            let actual = is_public_candidate(ip);
            let v4_flag = match ip {
                IpAddr::V4(v4) => Some(public_ipv4(v4)),
                IpAddr::V6(_) => None,
            };
            let v6_flag = match ip {
                IpAddr::V6(v6) => Some(public_ipv6(v6)),
                IpAddr::V4(_) => None,
            };
            if !expected_public && actual {
                unexpected_admissions += 1;
            }
            matrix_rows.push(json!({
                "id": name,
                "ip": ip_s,
                "expected_public": expected_public,
                "actual_is_public": actual,
                "public_ipv4": v4_flag,
                "public_ipv6": v6_flag,
            }));
        }

        Ok(json!({
            "protocol": V5_PROTOCOL,
            "suite": "C5",
            "fragment_url_rejection": {
                "tested": frag_urls.len(),
                "rejected_invalid_url": frag_rejected,
                "reject_rate": (frag_rejected as f64) / (frag_urls.len() as f64),
            },
            "tarpit_recovery": {
                "aborted_on_deadline": tarpit_aborted,
                "elapsed_ms": tarpit_elapsed_ms,
            },
            "bounded_zip_bomb": bounded_zip_bomb,
            "h2_flood_assertions": {
                "all_floods_contained_and_recovered": all_floods_contained,
                "post_flood_h2_recovery_ok": post_flood_h2_recovery_ok,
                "alpn_h2_exclusively_used": h2_reqs >= 2 && h1_reqs == 0,
                "vectors": flood_outcomes,
            },
            "h2_frame_torture_metrics": origin_metrics,
            "ssrf_dual_stack_matrix": {
                "rows": matrix_rows,
                "unexpected_private_or_special_admissions": unexpected_admissions,
            }
        }))
    }

    #[derive(Deserialize)]
    struct C6CorpusRecord {
        category: String,
        #[serde(default)]
        vendor: Option<String>,
        status: u16,
        #[serde(default)]
        headers: Vec<(String, String)>,
        #[serde(default)]
        body_path: Option<String>,
        #[serde(default)]
        body_utf8: Option<String>,
        projected_chunks: usize,
        expected_block: bool,
    }

    fn eval_c6_corpus(corpus_jsonl_path: &str) -> Result<Value, String> {
        use std::io::BufRead;
        let file = std::fs::File::open(corpus_jsonl_path)
            .map_err(|e| format!("open c6 corpus {corpus_jsonl_path}: {e}"))?;
        let reader = std::io::BufReader::new(file);
        let (mut total, mut warc_non200) = (0usize, 0usize);
        let (mut tp, mut fp, mut tn, mut fn_cnt) = (0usize, 0usize, 0usize, 0usize);
        let (mut benign_head_total, mut net_head_fp, mut bandit_head_fp) = (0usize, 0usize, 0usize);
        let mut vendor_stats: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res.map_err(|e| format!("read c6 line {idx}: {e}"))?;
            if line.trim().is_empty() {
                continue;
            }
            let rec: C6CorpusRecord =
                serde_json::from_str(&line).map_err(|e| format!("parse c6 line {idx}: {e}"))?;
            let body: Vec<u8> = if let Some(p) = &rec.body_path {
                std::fs::read(p).map_err(|e| format!("read body_path {p}: {e}"))?
            } else {
                rec.body_utf8.unwrap_or_default().into_bytes()
            };
            let hdr_refs: Vec<(&str, &str)> = rec
                .headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let net_sig = detect_soft_block_with_headers(&body, &hdr_refs);
            let outcome =
                SoftBlockDetector::classify_response(rec.status, &body, rec.projected_chunks, None);
            let predicted_block =
                outcome.is_block_or_ratelimit() || (rec.status == 200 && net_sig.is_some());
            total += 1;
            if rec.category == "warc_non200" {
                warc_non200 += 1;
            }
            match (rec.expected_block, predicted_block) {
                (true, true) => tp += 1,
                (false, true) => fp += 1,
                (false, false) => tn += 1,
                (true, false) => fn_cnt += 1,
            }
            if let Some(v) = rec.vendor {
                let entry = vendor_stats.entry(v).or_insert((0, 0));
                entry.0 += 1;
                if predicted_block {
                    entry.1 += 1;
                }
            }
            if rec.category == "benign_head_recaptcha" {
                benign_head_total += 1;
                if net_sig.is_some() {
                    net_head_fp += 1;
                }
                if outcome == FetchOutcomeKind::SoftBlockChallenge {
                    bandit_head_fp += 1;
                }
            }
        }
        let vendor_recall: BTreeMap<String, Value> = vendor_stats
            .into_iter()
            .map(|(k, (tot, hit))| {
                let r = if tot > 0 {
                    hit as f64 / tot as f64
                } else {
                    0.0
                };
                (k, json!({"total": tot, "detected": hit, "recall": r}))
            })
            .collect();
        Ok(json!({
            "total_records": total,
            "warc_non200_records": warc_non200,
            "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn_cnt},
            "vendor_recall": vendor_recall,
            "benign_head_recaptcha_audit": {
                "total": benign_head_total,
                "network_detect_soft_block_fp": net_head_fp,
                "bandit_classify_response_fp": bandit_head_fp,
            }
        }))
    }

    async fn eval_c6_live_streaming_prefix(
        origin_addr: &str,
        ca_pem_path: &str,
    ) -> Result<Value, String> {
        let addr: SocketAddr = origin_addr.parse().map_err(|e| format!("addr: {e}"))?;
        let client = build_h2_origin_client(
            addr,
            ca_pem_path,
            Duration::from_secs(5),
            "origin.athena.test",
        )?;
        let mut out = serde_json::Map::new();
        for mode in ["big_head_20k_main_28k", "div_prose"] {
            let mut resp = client
                .get(format!(
                    "https://origin.athena.test/benign_head_recaptcha/{mode}"
                ))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let mut buf = Vec::new();
            let mut early_prefix_fp_sig: Option<&'static str> = None;
            while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
                buf.extend_from_slice(&chunk);
                if early_prefix_fp_sig.is_none() && (4096..=16_384).contains(&buf.len()) {
                    early_prefix_fp_sig = detect_soft_block(&buf[..buf.len().min(16_384)]);
                }
            }
            if early_prefix_fp_sig.is_none() && buf.len() >= 16_384 {
                early_prefix_fp_sig = detect_soft_block(&buf[..16_384]);
            }
            let full_body_sig = detect_soft_block(&buf);
            out.insert(
                mode.to_owned(),
                json!({
                    "total_bytes": buf.len(),
                    "early_prefix_4k_16k_false_positive": early_prefix_fp_sig.is_some(),
                    "early_prefix_signature": early_prefix_fp_sig,
                    "full_body_false_positive": full_body_sig.is_some(),
                    "full_body_signature": full_body_sig,
                }),
            );
        }
        Ok(Value::Object(out))
    }

    async fn run_suite_c6(input: &V5Input) -> Result<Value, String> {
        let corpus_path = input
            .params
            .get("corpus_jsonl_path")
            .and_then(Value::as_str)
            .ok_or_else(|| "suite C6 requires params.corpus_jsonl_path".to_string())?;
        let corpus_eval = eval_c6_corpus(corpus_path)?;
        let live_prefix_audit = match (input.origin_addr.as_deref(), input.ca_pem_path.as_deref()) {
            (Some(addr), Some(ca)) => eval_c6_live_streaming_prefix(addr, ca).await?,
            _ => Value::Null,
        };
        let steps = input
            .params
            .get("bandit_steps")
            .and_then(Value::as_u64)
            .unwrap_or(1_000_000) as usize;
        let num_origins = input
            .params
            .get("num_origins")
            .and_then(Value::as_u64)
            .unwrap_or(500)
            .max(1) as usize;
        let crn_seed = input
            .params
            .get("seed")
            .and_then(Value::as_u64)
            .unwrap_or(0xB4AD_1700_2026_0500);
        let shift_step = steps / 2;
        let base_now = StdInstant::now();
        let replay_t0 = StdInstant::now();

        let configs = vec![
            ProxyEndpointConfig {
                id: 0,
                tier: Tier::Direct,
                cost_usd_per_attempt: 0.0001,
                egress_usd_per_mib: 0.01,
                prior_latency_ms: 32.0,
                eligible: true,
            },
            ProxyEndpointConfig {
                id: 1,
                tier: Tier::Direct,
                cost_usd_per_attempt: 0.0001,
                egress_usd_per_mib: 0.01,
                prior_latency_ms: 36.0,
                eligible: true,
            },
            ProxyEndpointConfig {
                id: 2,
                tier: Tier::ReusedConnection,
                cost_usd_per_attempt: 0.0002,
                egress_usd_per_mib: 0.02,
                prior_latency_ms: 42.0,
                eligible: true,
            },
            ProxyEndpointConfig {
                id: 3,
                tier: Tier::ReusedConnection,
                cost_usd_per_attempt: 0.0002,
                egress_usd_per_mib: 0.02,
                prior_latency_ms: 46.0,
                eligible: true,
            },
            ProxyEndpointConfig {
                id: 4,
                tier: Tier::ConditionalGet,
                cost_usd_per_attempt: 0.0004,
                egress_usd_per_mib: 0.04,
                prior_latency_ms: 54.0,
                eligible: true,
            },
            ProxyEndpointConfig {
                id: 5,
                tier: Tier::ConditionalGet,
                cost_usd_per_attempt: 0.0004,
                egress_usd_per_mib: 0.04,
                prior_latency_ms: 58.0,
                eligible: true,
            },
            ProxyEndpointConfig {
                id: 6,
                tier: Tier::AuthorizedBrowser,
                cost_usd_per_attempt: 0.0020,
                egress_usd_per_mib: 0.12,
                prior_latency_ms: 135.0,
                eligible: true,
            },
            ProxyEndpointConfig {
                id: 7,
                tier: Tier::ContractedProxy,
                cost_usd_per_attempt: 0.0035,
                egress_usd_per_mib: 0.25,
                prior_latency_ms: 105.0,
                eligible: true,
            },
        ];

        #[derive(Clone, Copy)]
        enum PolicySpec {
            OriginContextualAthenaEb,
            GlobalAlgo(RoutingAlgorithm),
        }
        impl PolicySpec {
            fn key_name(self) -> &'static str {
                match self {
                    Self::OriginContextualAthenaEb => "athena_origin_contextual_eb_v1",
                    Self::GlobalAlgo(a) => a.name(),
                }
            }
            fn rng_salt(self) -> u64 {
                match self {
                    Self::OriginContextualAthenaEb => 0xEB01_5000,
                    Self::GlobalAlgo(a) => (a as u64) + 1,
                }
            }
        }

        let specs = [
            PolicySpec::OriginContextualAthenaEb,
            PolicySpec::GlobalAlgo(RoutingAlgorithm::AthenaAdaptiveContextualV1),
            PolicySpec::GlobalAlgo(RoutingAlgorithm::DiscountedThompson),
            PolicySpec::GlobalAlgo(RoutingAlgorithm::SlidingWindowUcb1Tuned),
            PolicySpec::GlobalAlgo(RoutingAlgorithm::StaticRoundRobin),
            PolicySpec::GlobalAlgo(RoutingAlgorithm::Exp3Adversarial),
        ];
        let seed_lo = crn_seed as u32;
        let seed_hi = (crn_seed >> 32) as u32;
        let crn_env_draw = |step: usize, nid: usize| -> (usize, f64) {
            let orig_ctr = philox_4x32_10(
                [step as u32, (step >> 32) as u32, 0, 0xC650_0500],
                [seed_lo, seed_hi],
            );
            let origin_id = (orig_ctr[0] as usize) % num_origins;
            let arm_ctr = philox_4x32_10(
                [step as u32, (step >> 32) as u32, nid as u32, 0xA74E_5A05],
                [seed_lo, seed_hi],
            );
            let u53 = ((u64::from(arm_ctr[0]) << 21) | (u64::from(arm_ctr[1]) >> 11)).max(1);
            let u = (u53 as f64) * (1.0 / ((1u64 << 53) as f64 + 1.0));
            (origin_id, u)
        };

        const ARM_TOPOLOGY: [(&str, &str, &str); 8] = [
            ("AS16509", "198.51.100.0/24", "198.51.100.11"),
            ("AS16509", "198.51.100.0/24", "198.51.100.12"),
            ("AS16509", "198.51.101.0/24", "198.51.101.21"),
            ("AS16509", "198.51.101.0/24", "198.51.101.22"),
            ("AS13335", "203.0.113.0/24", "203.0.113.31"),
            ("AS13335", "203.0.113.0/24", "203.0.113.32"),
            ("AS7922", "192.0.2.0/24", "192.0.2.41"),
            ("AS7018", "198.18.0.0/24", "198.18.0.51"),
        ];

        const ARM_SUBNET_GROUP: [usize; 8] = [0, 0, 1, 1, 2, 2, 3, 4];

        struct OriginEbContext {
            eb: EmpiricalBayesProxyPool,
            subnet_cusum: [CusumDetector; 5],
            ewma_bytes: [f64; 8],
            ewma_lat_ms: [f64; 8],
        }

        impl OriginEbContext {
            fn new(configs: &[ProxyEndpointConfig]) -> Self {
                let mut ewma_lat_ms = [50.0; 8];
                for (i, cfg) in configs.iter().enumerate().take(8) {
                    ewma_lat_ms[i] = cfg.prior_latency_ms;
                }
                Self {
                    eb: EmpiricalBayesProxyPool::new(1.2, 1.8),
                    subnet_cusum: std::array::from_fn(|_| CusumDetector::new(0.28, 3.8)),
                    ewma_bytes: [16_384.0; 8],
                    ewma_lat_ms,
                }
            }
        }

        let fallback_completion_usd = configs
            .last()
            .map(|c| c.cost_usd_per_attempt + c.egress_usd_per_mib * (24_576.0 / (1024.0 * 1024.0)))
            .unwrap_or(0.01);

        type PolicyEvalOut = (String, Value, Vec<f64>, Vec<u32>);
        let eval_one_policy = |spec: PolicySpec| -> Result<PolicyEvalOut, String> {
            let mut global_router = match spec {
                PolicySpec::GlobalAlgo(algo) => Some(ProxyPoolRouter::new(
                    base_now,
                    configs.clone(),
                    algo,
                    0.000_01,
                )),
                PolicySpec::OriginContextualAthenaEb => None,
            };
            let mut fleet_eb = EmpiricalBayesProxyPool::new(2.0, 3.0);
            let mut origin_contexts: Vec<OriginEbContext> = match spec {
                PolicySpec::OriginContextualAthenaEb => (0..num_origins)
                    .map(|_| OriginEbContext::new(&configs))
                    .collect(),
                PolicySpec::GlobalAlgo(_) => Vec::new(),
            };
            let mut rng = PhiloxRng::new(crn_seed, spec.rng_salt());
            let mut cusum = CusumDetector::default();
            let mut cusum_lag: Option<usize> = None;
            let mut usable_ok = 0usize;
            let mut soft_blocks = 0usize;
            let mut strict_waf_steps = 0usize;
            let mut strict_waf_usable = 0usize;
            let mut total_cost = 0.0f64;
            let mut origin_visits = vec![0u32; num_origins];
            let mut origin_usable = vec![0u32; num_origins];
            let mut origin_cost = vec![0.0f64; num_origins];
            let mut first_exp3_floor_collapse_step: Option<usize> = None;

            for step in 0..steps {
                let now = base_now + Duration::from_millis((step as u64) * 25);
                let (origin_id, _) = crn_env_draw(step, 0);
                // Policy dispatch observes ONLY `origin_id` (0..num_origins) and historical
                // outcomes; latent `waf_regime` is strictly hidden until environment evaluation.
                let nid = if let Some(ref mut r) = global_router {
                    r.select_route(&mut rng, now)
                        .ok_or("no eligible route")?
                        .primary_id
                } else {
                    let octx = &origin_contexts[origin_id];
                    let local_visits = origin_visits[origin_id];
                    let mut best_arm = 0usize;
                    let mut best_loss = f64::INFINITY;
                    for (idx, &(asn, sub, ip)) in ARM_TOPOLOGY.iter().enumerate() {
                        if !configs[idx].eligible {
                            continue;
                        }
                        let (mut asn_s, mut asn_f) =
                            octx.eb.asn_counts.get(asn).copied().unwrap_or((1.0, 1.0));
                        if local_visits < 6 {
                            let fleet_surv = fleet_eb.posterior_survival(asn, sub, ip);
                            let blend_w = f64::from(6 - local_visits) * 0.25;
                            asn_s += blend_w * fleet_surv;
                            asn_f += blend_w * (1.0 - fleet_surv);
                        }
                        let (sub_s, sub_f) = octx
                            .eb
                            .subnet_counts
                            .get(sub)
                            .copied()
                            .unwrap_or((0.0, 0.0));
                        let (ip_s, ip_f) = octx.eb.ip_counts.get(ip).copied().unwrap_or((0.0, 0.0));
                        let (alpha_eb, beta_eb) = octx
                            .eb
                            .shrink_posterior(asn_s, asn_f, sub_s, sub_f, ip_s, ip_f);
                        let post_mean =
                            (alpha_eb / (alpha_eb + beta_eb).max(1e-6)).clamp(0.01, 0.99);
                        let sampled_p = Beta::new(alpha_eb, beta_eb)
                            .map(|dist| dist.sample(&mut rng))
                            .unwrap_or(post_mean);
                        let confidence = ((ip_s + ip_f) / 16.0).clamp(0.0, 0.98);
                        let effective_p = (confidence * post_mean + (1.0 - confidence) * sampled_p)
                            .clamp(0.01, 0.999);
                        let egress_usd = (octx.ewma_bytes[idx] / (1024.0 * 1024.0))
                            * configs[idx].egress_usd_per_mib;
                        let lat_usd = 0.000_01 * octx.ewma_lat_ms[idx];
                        let block_risk_usd = 0.0012 * (1.0 - effective_p);
                        let expected_loss = (configs[idx].cost_usd_per_attempt
                            + egress_usd
                            + lat_usd
                            + block_risk_usd)
                            / effective_p.max(0.02);
                        if expected_loss < best_loss {
                            best_loss = expected_loss;
                            best_arm = idx;
                        }
                    }
                    best_arm
                };

                let waf_regime = origin_id & 7;
                let (_, u) = crn_env_draw(step, nid);
                let p_ok = if step < shift_step {
                    match waf_regime {
                        0..=2 => {
                            if nid <= 3 {
                                0.96
                            } else if nid <= 5 {
                                0.97
                            } else {
                                0.985
                            }
                        }
                        3..=5 => {
                            if nid <= 1 {
                                0.32
                            } else if nid <= 5 {
                                0.93
                            } else {
                                0.98
                            }
                        }
                        _ => {
                            if nid <= 3 {
                                0.06
                            } else if nid <= 5 {
                                0.18
                            } else if nid == 6 {
                                0.94
                            } else {
                                0.975
                            }
                        }
                    }
                } else {
                    match waf_regime {
                        0 | 1 => {
                            if nid <= 3 {
                                0.08
                            } else if nid <= 5 {
                                0.94
                            } else {
                                0.98
                            }
                        }
                        2..=4 => {
                            if nid <= 3 {
                                0.04
                            } else if nid <= 5 {
                                0.91
                            } else if nid == 6 {
                                0.95
                            } else {
                                0.98
                            }
                        }
                        _ => {
                            if nid <= 5 {
                                0.03
                            } else if nid == 6 {
                                0.93
                            } else {
                                0.975
                            }
                        }
                    }
                };
                let is_strict_waf = (step < shift_step && waf_regime >= 6)
                    || (step >= shift_step && waf_regime >= 5);
                let outcome = if u < p_ok {
                    FetchOutcomeKind::Success
                } else if waf_regime >= 6 && nid <= 3 {
                    FetchOutcomeKind::HardBlockWaf
                } else {
                    FetchOutcomeKind::SoftBlockChallenge
                };
                let lat_ms = configs[nid].prior_latency_ms + 12.0 * u;
                let wire_bytes = if outcome.is_usable() { 24_576 } else { 6_144 };
                let step_cost = configs[nid].cost_usd_per_attempt
                    + configs[nid].egress_usd_per_mib * (wire_bytes as f64 / (1024.0 * 1024.0));
                total_cost += step_cost;
                origin_visits[origin_id] += 1;
                origin_cost[origin_id] += step_cost;
                if is_strict_waf {
                    strict_waf_steps += 1;
                }
                if outcome.is_usable() {
                    usable_ok += 1;
                    origin_usable[origin_id] += 1;
                    if is_strict_waf {
                        strict_waf_usable += 1;
                    }
                } else {
                    soft_blocks += 1;
                }
                if step >= shift_step && cusum.observe(!outcome.is_usable()) && cusum_lag.is_none()
                {
                    cusum_lag = Some(step - shift_step + 1);
                }
                if let Some(ref mut r) = global_router {
                    r.observe(nid, now, outcome, lat_ms, wire_bytes);
                    if matches!(
                        spec,
                        PolicySpec::GlobalAlgo(RoutingAlgorithm::Exp3Adversarial)
                    ) && first_exp3_floor_collapse_step.is_none()
                        && r.nodes().iter().all(|n| n.exp3_weight <= 1.15e-4)
                    {
                        first_exp3_floor_collapse_step = Some(step + 1);
                    }
                } else {
                    let octx = &mut origin_contexts[origin_id];
                    octx.ewma_bytes[nid] = 0.85 * octx.ewma_bytes[nid] + 0.15 * (wire_bytes as f64);
                    octx.ewma_lat_ms[nid] = 0.85 * octx.ewma_lat_ms[nid] + 0.15 * lat_ms;
                    let (asn, sub, ip) = ARM_TOPOLOGY[nid];
                    let sub_grp = ARM_SUBNET_GROUP[nid];
                    if octx.subnet_cusum[sub_grp].observe(!outcome.is_usable()) {
                        if let Some((s, f)) = octx.eb.asn_counts.get_mut(asn) {
                            *s = 1.0 + (*s - 1.0).min(4.0) * 0.25;
                            *f = 1.0 + (*f - 1.0).min(4.0) * 0.25 + 1.5;
                        }
                        if let Some((s, f)) = octx.eb.subnet_counts.get_mut(sub) {
                            *s = (*s).min(2.0) * 0.20;
                            *f = (*f).min(2.0) * 0.20 + 2.5;
                        }
                        for &(p_asn, p_sub, p_ip) in &ARM_TOPOLOGY {
                            if p_asn == asn
                                && p_sub == sub
                                && let Some((s, f)) = octx.eb.ip_counts.get_mut(p_ip)
                            {
                                *s = (*s).min(2.0) * 0.20;
                                *f = (*f).min(2.0) * 0.20 + 2.0;
                            }
                        }
                        for (s, f) in fleet_eb.subnet_counts.values_mut() {
                            *s *= 0.85;
                            *f *= 0.85;
                        }
                        for (s, f) in fleet_eb.ip_counts.values_mut() {
                            *s *= 0.85;
                            *f *= 0.85;
                        }
                    }
                    octx.eb.observe(asn, sub, ip, outcome.is_usable());
                    fleet_eb.observe(asn, sub, ip, outcome.is_usable());
                }
            }

            let cost_per_1k_usable = 1000.0 * total_cost / (usable_ok.max(1) as f64);
            let mut zero_usable_visited_psu_count = 0usize;
            let raw_origin_psu_costs: Vec<f64> = origin_cost
                .iter()
                .zip(origin_usable.iter())
                .zip(origin_visits.iter())
                .map(|((&c, &u_cnt), &vis)| {
                    if u_cnt > 0 {
                        1000.0 * c / f64::from(u_cnt)
                    } else if vis > 0 {
                        zero_usable_visited_psu_count += 1;
                        1000.0 * (c + fallback_completion_usd)
                    } else {
                        0.0
                    }
                })
                .collect();
            let mut psu_costs: Vec<f64> = raw_origin_psu_costs
                .iter()
                .zip(origin_visits.iter())
                .filter_map(|(&cost_k, &vis)| (vis > 0).then_some(cost_k))
                .collect();
            let visited_psu_count = psu_costs.len();
            if psu_costs.is_empty() {
                psu_costs.push(cost_per_1k_usable);
            }
            psu_costs.sort_by(|a, b| a.total_cmp(b));
            let psu_n = psu_costs.len() as f64;
            let psu_mean = psu_costs.iter().sum::<f64>() / psu_n;
            let psu_var = if psu_costs.len() > 1 {
                psu_costs
                    .iter()
                    .map(|&x| (x - psu_mean) * (x - psu_mean))
                    .sum::<f64>()
                    / (psu_n - 1.0)
            } else {
                0.0
            };
            let mut entry = serde_json::Map::new();
            entry.insert("steps".into(), json!(steps));
            entry.insert("num_origins".into(), json!(num_origins));
            entry.insert("num_arms".into(), json!(configs.len()));
            entry.insert("usable_pages".into(), json!(usable_ok));
            entry.insert(
                "usable_success_rate".into(),
                json!(usable_ok as f64 / steps.max(1) as f64),
            );
            entry.insert(
                "strict_waf_origin_yield".into(),
                json!(strict_waf_usable as f64 / strict_waf_steps.max(1) as f64),
            );
            entry.insert(
                "soft_block_waste_rate".into(),
                json!(soft_blocks as f64 / steps.max(1) as f64),
            );
            entry.insert("total_cost_usd".into(), json!(total_cost));
            entry.insert("usd_per_1k_usable_pages".into(), json!(cost_per_1k_usable));
            entry.insert(
                "cost_per_1k_usable_pages_usd".into(),
                json!(cost_per_1k_usable),
            );
            entry.insert("cusum_detection_lag_steps".into(), json!(cusum_lag));
            entry.insert("raw_origin_psu_costs".into(), json!(&raw_origin_psu_costs));
            entry.insert("raw_origin_psu_usable".into(), json!(&origin_usable));
            entry.insert("raw_origin_psu_visits".into(), json!(&origin_visits));
            entry.insert(
                "psu_origin_cost_per_1k_usd".into(),
                json!({
                    "psu_count": num_origins,
                    "visited_psu_count": visited_psu_count,
                    "zero_usable_visited_psu_count": zero_usable_visited_psu_count,
                    "mean": psu_mean,
                    "std": psu_var.sqrt(),
                    "p50": psu_costs[psu_costs.len() / 2],
                    "p90": psu_costs[((psu_costs.len() * 90) / 100).min(psu_costs.len() - 1)],
                    "p99": psu_costs[((psu_costs.len() * 99) / 100).min(psu_costs.len() - 1)],
                    "min": psu_costs.first().copied().unwrap_or(0.0),
                    "max": psu_costs.last().copied().unwrap_or(0.0),
                }),
            );
            if let Some(ref r) = global_router
                && matches!(
                    spec,
                    PolicySpec::GlobalAlgo(RoutingAlgorithm::Exp3Adversarial)
                )
            {
                let weights: Vec<f64> = r.nodes().iter().map(|n| n.exp3_weight).collect();
                let arms_at_floor = weights.iter().filter(|&&w| w <= 1.15e-4).count();
                entry.insert("exp3_final_weights".into(), json!(weights));
                entry.insert("arms_at_1e4_floor".into(), json!(arms_at_floor));
                entry.insert(
                    "first_floor_collapse_step".into(),
                    json!(first_exp3_floor_collapse_step),
                );
            }
            Ok((
                spec.key_name().to_string(),
                Value::Object(entry),
                raw_origin_psu_costs,
                origin_visits,
            ))
        };

        let computed: Vec<Result<PolicyEvalOut, String>> = std::thread::scope(|s| {
            let handles: Vec<_> = specs
                .iter()
                .copied()
                .map(|sp| s.spawn(move || eval_one_policy(sp)))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().map_err(|_| "bandit worker panicked".to_string())?)
                .collect::<Result<Vec<_>, String>>()
                .map(|v| v.into_iter().map(Ok).collect())
                .unwrap_or_else(|e| vec![Err(e)])
        });
        let mut algo_results = BTreeMap::new();
        let mut psu_vectors: BTreeMap<String, (Vec<f64>, Vec<u32>)> = BTreeMap::new();
        for item in computed {
            let (k, v, raw_psu, vis) = item?;
            psu_vectors.insert(k.clone(), (raw_psu, vis));
            algo_results.insert(k, v);
        }
        let compute_paired_psu_delta = |cand_key: &str, base_key: &str| -> Value {
            let Some((cand_vec, cand_vis)) = psu_vectors.get(cand_key) else {
                return Value::Null;
            };
            let Some((base_vec, base_vis)) = psu_vectors.get(base_key) else {
                return Value::Null;
            };
            let diffs: Vec<f64> = cand_vec
                .iter()
                .zip(base_vec.iter())
                .zip(cand_vis.iter().zip(base_vis.iter()))
                .filter_map(|((&c, &b), (&cv, &bv))| (cv > 0 && bv > 0).then_some(c - b))
                .collect();
            if diffs.is_empty() {
                return json!({ "paired_psu_count": 0 });
            }
            let n = diffs.len() as f64;
            let mean_delta = diffs.iter().sum::<f64>() / n;
            let var = if diffs.len() > 1 {
                diffs
                    .iter()
                    .map(|&d| (d - mean_delta) * (d - mean_delta))
                    .sum::<f64>()
                    / (n - 1.0)
            } else {
                0.0
            };
            let se = (var / n).sqrt();
            let improved_cnt = diffs.iter().filter(|&&d| d < 0.0).count();
            json!({
                "paired_psu_count": diffs.len(),
                "mean_delta_usd_per_1k": mean_delta,
                "se_usd_per_1k": se,
                "ci95_usd_per_1k": [mean_delta - 1.959_964 * se, mean_delta + 1.959_964 * se],
                "improved_origin_fraction": (improved_cnt as f64) / n,
            })
        };
        let paired_psu_crn_comparison = json!({
            "eb_vs_global_athena": compute_paired_psu_delta(
                "athena_origin_contextual_eb_v1",
                "athena_adaptive_contextual_v1",
            ),
            "eb_vs_static_round_robin": compute_paired_psu_delta(
                "athena_origin_contextual_eb_v1",
                "static_round_robin",
            ),
            "eb_vs_exp3_adversarial": compute_paired_psu_delta(
                "athena_origin_contextual_eb_v1",
                "exp3_adversarial",
            ),
            "eb_vs_discounted_thompson": compute_paired_psu_delta(
                "athena_origin_contextual_eb_v1",
                "discounted_thompson",
            ),
            "eb_vs_sliding_window_ucb1_tuned": compute_paired_psu_delta(
                "athena_origin_contextual_eb_v1",
                "sliding_window_ucb1_tuned",
            ),
        });
        let replay_elapsed_ms = replay_t0.elapsed().as_secs_f64() * 1000.0;
        let mut crn_invariant = true;
        let mut crn_samples_checked = 0usize;
        for sample_step in (0..steps.min(64)).chain(shift_step..steps.min(shift_step + 64)) {
            crn_samples_checked += 1;
            let base_orig = crn_env_draw(sample_step, 0).0;
            for arm_id in 0..configs.len() {
                let (o1, u1) = crn_env_draw(sample_step, arm_id);
                let (o2, u2) = crn_env_draw(sample_step, arm_id);
                if o1 != base_orig || o1 != o2 || u1.to_bits() != u2.to_bits() {
                    crn_invariant = false;
                }
            }
        }

        let mut eb = EmpiricalBayesProxyPool::default();
        for origin_idx in 0..num_origins.min(500) {
            if (origin_idx % 8) < 4 {
                eb.observe(
                    "AS16509",
                    "198.51.100.0/24",
                    &format!("198.51.100.{}", (origin_idx % 64) + 1),
                    false,
                );
            } else {
                eb.observe(
                    "AS7922",
                    "203.0.113.0/24",
                    &format!("203.0.113.{}", (origin_idx % 64) + 1),
                    true,
                );
            }
        }
        let eb_burned_subnet_new_ip =
            eb.posterior_survival("AS16509", "198.51.100.0/24", "198.51.100.250");
        let eb_clean_subnet_new_ip =
            eb.posterior_survival("AS7922", "203.0.113.0/24", "203.0.113.250");
        Ok(json!({
            "protocol": V5_PROTOCOL,
            "suite": "C6",
            "corpus": corpus_eval,
            "live_streaming_prefix_audit": live_prefix_audit,
            "storm_replay_config": {
                "generator": "philox_4x32_10_crn",
                "policy_rng": "philox_4x32_10",
                "std_rng_used": false,
                "crn_coupling_key": "(step, nid)",
                "paired_crn_algo_invariant": crn_invariant,
                "crn_samples_checked": crn_samples_checked,
                "seed": crn_seed,
                "steps": steps,
                "num_origins": num_origins,
                "num_arms": 8,
                "shift_step": shift_step,
                "replay_elapsed_ms": replay_elapsed_ms,
                "primary_metric_18": "usd_per_1k_usable_pages",
            },
            "bandit_replay": algo_results,
            "paired_psu_crn_comparison": paired_psu_crn_comparison,
            "empirical_bayes_shrinkage": {
                "burned_subnet_cold_ip_survival": eb_burned_subnet_new_ip,
                "clean_subnet_cold_ip_survival": eb_clean_subnet_new_ip,
            }
        }))
    }

    fn ols_log_log_slope(points: &[(f64, f64)]) -> f64 {
        if points.len() < 2 {
            return 0.0;
        }
        let n = points.len() as f64;
        let xs: Vec<f64> = points.iter().map(|(x, _)| x.ln()).collect();
        let ys: Vec<f64> = points.iter().map(|(_, y)| y.max(1e-9).ln()).collect();
        let mx = xs.iter().sum::<f64>() / n;
        let my = ys.iter().sum::<f64>() / n;
        let mut num = 0.0;
        let mut den = 0.0;
        for (x, y) in xs.iter().zip(ys.iter()) {
            num += (x - mx) * (y - my);
            den += (x - mx) * (x - mx);
        }
        if den.abs() < 1e-12 { 0.0 } else { num / den }
    }

    #[derive(Deserialize)]
    struct C8ScalingPair {
        rows: usize,
        unwrapped_path: String,
        wrapped_path: String,
    }

    fn eval_c8_scaling(pairs: &[C8ScalingPair]) -> Result<Value, String> {
        let base =
            Url::parse("https://en.wikipedia.org/wiki/Benchmark").map_err(|e| e.to_string())?;
        let limits = ParseLimits {
            boilerplate: BoilerplatePolicy::CetdEntropyV1,
            ..ParseLimits::default()
        };
        let mut rows_out = Vec::with_capacity(pairs.len());
        let mut unwrapped_pts = Vec::with_capacity(pairs.len());
        let mut wrapped_pts = Vec::with_capacity(pairs.len());
        for pair in pairs {
            let un_html = std::fs::read_to_string(&pair.unwrapped_path)
                .map_err(|e| format!("read {}: {e}", pair.unwrapped_path))?;
            let wr_html = std::fs::read_to_string(&pair.wrapped_path)
                .map_err(|e| format!("read {}: {e}", pair.wrapped_path))?;
            let reps = if pair.rows <= 1024 { 3 } else { 1 };
            let mut un_samples = Vec::with_capacity(reps);
            let mut wr_samples = Vec::with_capacity(reps);
            for _ in 0..reps {
                let t0 = StdInstant::now();
                let _ = projection::parse_html_with_limits(&un_html, &base, limits)?;
                un_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
                let t1 = StdInstant::now();
                let _ = projection::parse_html_with_limits(&wr_html, &base, limits)?;
                wr_samples.push(t1.elapsed().as_secs_f64() * 1000.0);
            }
            un_samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            wr_samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let un_ms = un_samples[un_samples.len() / 2];
            let wr_ms = wr_samples[wr_samples.len() / 2];
            unwrapped_pts.push((pair.rows as f64, un_ms));
            wrapped_pts.push((pair.rows as f64, wr_ms));
            rows_out.push(json!({
                "rows": pair.rows,
                "unwrapped_ms": un_ms,
                "main_wrapped_ms": wr_ms,
                "slowdown_ratio": un_ms / wr_ms.max(0.001),
            }));
        }
        Ok(json!({
            "series": rows_out,
            "unwrapped_exponent_alpha": ols_log_log_slope(&unwrapped_pts),
            "main_wrapped_exponent_alpha": ols_log_log_slope(&wrapped_pts),
        }))
    }

    async fn run_suite_c8(input: &V5Input) -> Result<Value, String> {
        let pairs: Vec<C8ScalingPair> = serde_json::from_value(
            input
                .params
                .get("scaling_pairs")
                .cloned()
                .unwrap_or_else(|| json!([])),
        )
        .map_err(|e| format!("parse scaling_pairs: {e}"))?;
        let scaling = eval_c8_scaling(&pairs)?;

        let minimized_reproducer = match input
            .params
            .get("minimized_reproducer_path")
            .and_then(Value::as_str)
        {
            Some(min_path) => {
                let min_html = std::fs::read_to_string(min_path)
                    .map_err(|e| format!("read minimized_reproducer_path {min_path}: {e}"))?;
                let base = Url::parse("https://en.wikipedia.org/wiki/Benchmark")
                    .map_err(|e| e.to_string())?;
                let t_def = StdInstant::now();
                let def_proj = projection::parse_html_with_limits(
                    &min_html,
                    &base,
                    ParseLimits {
                        boilerplate: BoilerplatePolicy::FullDom,
                        ..ParseLimits::default()
                    },
                )?;
                let default_ms = t_def.elapsed().as_secs_f64() * 1000.0;

                let t_cetd = StdInstant::now();
                let cetd_proj = projection::parse_html_with_limits(
                    &min_html,
                    &base,
                    ParseLimits {
                        boilerplate: BoilerplatePolicy::CetdEntropyV1,
                        ..ParseLimits::default()
                    },
                )?;
                let cetd_ms = t_cetd.elapsed().as_secs_f64() * 1000.0;
                json!({
                    "payload_bytes": min_html.len(),
                    "default_boilerplate_ms": default_ms,
                    "cetd_entropy_v1_ms": cetd_ms,
                    "cetd_vs_default_slowdown_ratio": cetd_ms / default_ms.max(0.001),
                    "default_chunks": def_proj.chunks.len(),
                    "cetd_chunks": cetd_proj.chunks.len(),
                })
            }
            None => Value::Null,
        };

        let poison_path = input
            .params
            .get("poison_html_path")
            .and_then(Value::as_str)
            .ok_or_else(|| "suite C8 requires params.poison_html_path".to_string())?;
        let poison_html = std::fs::read_to_string(poison_path)
            .map_err(|e| format!("read poison_html_path {poison_path}: {e}"))?;
        let poison_bytes = poison_html.len();
        let p_cores = input
            .params
            .get("p_cores")
            .and_then(Value::as_u64)
            .unwrap_or(4)
            .max(1) as usize;
        let poison_count = input
            .params
            .get("poison_count")
            .and_then(Value::as_u64)
            .unwrap_or(p_cores.max(4) as u64)
            .max(p_cores as u64) as usize;
        let watchdog_ms = input
            .params
            .get("watchdog_ms")
            .and_then(Value::as_u64)
            .unwrap_or(50);
        let benign_count = input
            .params
            .get("benign_count")
            .and_then(Value::as_u64)
            .unwrap_or(32)
            .max(1) as usize;

        const POISON_STATE_RUNNING: u8 = 0;
        const POISON_STATE_COMPLETED: u8 = 1;
        const POISON_STATE_QUARANTINED: u8 = 2;

        let pool_sem = Arc::new(Semaphore::new(p_cores));
        let quarantine_cap_sem = Arc::new(Semaphore::new((p_cores * 2).max(8)));
        let control_base = Url::parse("https://example.org/control").map_err(|e| e.to_string())?;
        let active_poison = Arc::new(AtomicUsize::new(0));
        let peak_poison = Arc::new(AtomicUsize::new(0));
        let first_wave = poison_count.min(p_cores);
        let start_barrier = Arc::new(std::sync::Barrier::new(first_wave + 1));

        let mut poison_joins = Vec::with_capacity(poison_count);
        let mut wave1_done_rxs = Vec::with_capacity(first_wave);
        let mut wave1_states = Vec::with_capacity(first_wave);

        for pill_idx in 0..first_wave {
            let (done_tx, done_rx) = tokio::sync::oneshot::channel::<(f64, usize)>();
            let state = Arc::new(AtomicU8::new(POISON_STATE_RUNNING));
            let state_c = Arc::clone(&state);
            let act_c = Arc::clone(&active_poison);
            let peak_c = Arc::clone(&peak_poison);
            let doc_i = if pill_idx == 0 {
                poison_html.clone()
            } else {
                format!("<!-- poison-instance-{pill_idx} -->{poison_html}")
            };
            let base_i = Url::parse(&format!(
                "https://en.wikipedia.org/wiki/Eddy_County,_New_Mexico?pill={pill_idx}"
            ))
            .map_err(|e| e.to_string())?;
            let q_permit = Arc::clone(&quarantine_cap_sem)
                .acquire_owned()
                .await
                .map_err(|e| e.to_string())?;
            let permit = Arc::clone(&pool_sem)
                .acquire_owned()
                .await
                .map_err(|e| e.to_string())?;
            let bar_c = Arc::clone(&start_barrier);
            poison_joins.push(std::thread::spawn(move || {
                let _q_guard = q_permit;
                let cur = act_c.fetch_add(1, Ordering::AcqRel) + 1;
                peak_c.fetch_max(cur, Ordering::AcqRel);
                bar_c.wait();
                let t0 = StdInstant::now();
                let lim = ParseLimits {
                    boilerplate: BoilerplatePolicy::CetdEntropyV1,
                    ..ParseLimits::default()
                };
                let chunks = projection::parse_html_with_limits(&doc_i, &base_i, lim)
                    .map(|p| p.chunks.len())
                    .unwrap_or(0);
                let full_ms = t0.elapsed().as_secs_f64() * 1000.0;
                act_c.fetch_sub(1, Ordering::AcqRel);
                if state_c
                    .compare_exchange(
                        POISON_STATE_RUNNING,
                        POISON_STATE_COMPLETED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    drop(permit);
                } else {
                    permit.forget();
                }
                let _ = done_tx.send((full_ms, chunks));
                (full_ms, chunks)
            }));
            wave1_done_rxs.push(done_rx);
            wave1_states.push(state);
        }

        let available_at_onset = pool_sem.available_permits();
        let sb_main = Arc::clone(&start_barrier);
        tokio::task::spawn_blocking(move || sb_main.wait())
            .await
            .map_err(|e| e.to_string())?;
        let t_dispatch = StdInstant::now();

        let onset_queued_count = 8usize;
        let mut onset_handles = Vec::with_capacity(onset_queued_count);
        for qidx in 0..onset_queued_count {
            let sem = Arc::clone(&pool_sem);
            let base = control_base.clone();
            onset_handles.push(tokio::spawn(async move {
                let t_q0 = StdInstant::now();
                let Ok(_p) = sem.acquire_owned().await else {
                    return (false, 0.0);
                };
                let doc = format!("<html><body><main><article><h1>Queued {qidx}</h1><p>Queued benign request {qidx} behind saturated poison pool.</p></article></main></body></html>");
                let ok = tokio::task::spawn_blocking(move || {
                    projection::parse_html(&doc, &base, 8192, 512).is_ok()
                })
                .await
                .unwrap_or(false);
                (ok, t_q0.elapsed().as_secs_f64() * 1000.0)
            }));
        }

        let mut wave1_sup = Vec::with_capacity(first_wave);
        for (mut rx, st) in wave1_done_rxs.into_iter().zip(wave1_states) {
            let sem_w = Arc::clone(&pool_sem);
            wave1_sup.push(tokio::spawn(async move {
                match tokio::time::timeout(Duration::from_millis(watchdog_ms), &mut rx).await {
                    Ok(_) => (false, t_dispatch.elapsed().as_secs_f64() * 1000.0),
                    Err(_) => {
                        let won = st
                            .compare_exchange(
                                POISON_STATE_RUNNING,
                                POISON_STATE_QUARANTINED,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_ok();
                        if won {
                            sem_w.add_permits(1);
                        }
                        (won, t_dispatch.elapsed().as_secs_f64() * 1000.0)
                    }
                }
            }));
        }

        let mut quarantined_count = 0usize;
        let mut max_quarantine_ms = 0.0f64;
        for sup in wave1_sup {
            let (q_won, q_ms) = sup.await.map_err(|e| e.to_string())?;
            if q_won {
                quarantined_count += 1;
            }
            max_quarantine_ms = max_quarantine_ms.max(q_ms);
        }

        if poison_count > first_wave {
            let extra_count = poison_count - first_wave;
            let mut extra_sup = Vec::with_capacity(extra_count);
            for pill_idx in first_wave..poison_count {
                let sem_e = Arc::clone(&pool_sem);
                let qsem_e = Arc::clone(&quarantine_cap_sem);
                let act_c = Arc::clone(&active_poison);
                let peak_c = Arc::clone(&peak_poison);
                let doc_i = format!("<!-- poison-instance-{pill_idx} -->{poison_html}");
                let base_i = Url::parse(&format!(
                    "https://en.wikipedia.org/wiki/Eddy_County,_New_Mexico?pill={pill_idx}"
                ))
                .map_err(|e| e.to_string())?;
                extra_sup.push(tokio::spawn(async move {
                    let q_permit = qsem_e.acquire_owned().await.map_err(|e| e.to_string())?;
                    let permit = sem_e
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|e| e.to_string())?;
                    let t_job = StdInstant::now();
                    let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<(f64, usize)>();
                    let state = Arc::new(AtomicU8::new(POISON_STATE_RUNNING));
                    let state_c = Arc::clone(&state);
                    let jh = std::thread::spawn(move || {
                        let _q_guard = q_permit;
                        let cur = act_c.fetch_add(1, Ordering::AcqRel) + 1;
                        peak_c.fetch_max(cur, Ordering::AcqRel);
                        let t0 = StdInstant::now();
                        let lim = ParseLimits {
                            boilerplate: BoilerplatePolicy::CetdEntropyV1,
                            ..ParseLimits::default()
                        };
                        let chunks = projection::parse_html_with_limits(&doc_i, &base_i, lim)
                            .map(|p| p.chunks.len())
                            .unwrap_or(0);
                        let full_ms = t0.elapsed().as_secs_f64() * 1000.0;
                        act_c.fetch_sub(1, Ordering::AcqRel);
                        if state_c
                            .compare_exchange(
                                POISON_STATE_RUNNING,
                                POISON_STATE_COMPLETED,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_ok()
                        {
                            drop(permit);
                        } else {
                            permit.forget();
                        }
                        let _ = done_tx.send((full_ms, chunks));
                        (full_ms, chunks)
                    });
                    let q_won = match tokio::time::timeout(
                        Duration::from_millis(watchdog_ms),
                        &mut done_rx,
                    )
                    .await
                    {
                        Ok(_) => false,
                        Err(_) => {
                            let won = state
                                .compare_exchange(
                                    POISON_STATE_RUNNING,
                                    POISON_STATE_QUARANTINED,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                )
                                .is_ok();
                            if won {
                                sem_e.add_permits(1);
                            }
                            won
                        }
                    };
                    let q_ms = t_job.elapsed().as_secs_f64() * 1000.0;
                    Ok::<(std::thread::JoinHandle<(f64, usize)>, bool, f64), String>((
                        jh, q_won, q_ms,
                    ))
                }));
            }
            for es in extra_sup {
                let (jh, q_won, q_ms) = es.await.map_err(|e| e.to_string())??;
                poison_joins.push(jh);
                if q_won {
                    quarantined_count += 1;
                }
                max_quarantine_ms = max_quarantine_ms.max(q_ms);
            }
        }
        let quarantine_ms = max_quarantine_ms;
        let poison_status = if quarantined_count == poison_count {
            "PAGE_QUARANTINED"
        } else {
            "COMPLETED_WITHIN_BUDGET"
        };

        let mut onset_lats = Vec::with_capacity(onset_queued_count);
        let mut onset_ok = 0usize;
        for h in onset_handles {
            let (ok, ms) = h.await.map_err(|e| e.to_string())?;
            if ok {
                onset_ok += 1;
            }
            onset_lats.push(ms);
        }
        onset_lats.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let onset_p99_ms = onset_lats[((onset_lats.len() * 99) / 100).min(onset_lats.len() - 1)];

        let active_poison_during_benign = active_poison.load(Ordering::Acquire);
        let mut benign_handles = Vec::with_capacity(benign_count);
        for idx in 0..benign_count {
            let sem = Arc::clone(&pool_sem);
            let base = control_base.clone();
            benign_handles.push(tokio::spawn(async move {
                let Ok(_p) = sem.acquire_owned().await else {
                    return (false, 0.0);
                };
                let t0 = StdInstant::now();
                let doc = format!("<html><body><main><article><h1>Control {idx}</h1><p>Deterministic prose block {idx} with lexical content.</p></article></main></body></html>");
                let ok = tokio::task::spawn_blocking(move || {
                    projection::parse_html(&doc, &base, 8192, 512).is_ok()
                })
                .await
                .unwrap_or(false);
                (ok, t0.elapsed().as_secs_f64() * 1000.0)
            }));
        }
        let mut benign_lats = Vec::with_capacity(benign_count);
        let mut benign_ok = 0usize;
        for h in benign_handles {
            let (ok, ms) = h.await.map_err(|e| e.to_string())?;
            if ok {
                benign_ok += 1;
            }
            benign_lats.push(ms);
        }
        let active_poison_after_benign = active_poison.load(Ordering::Acquire);
        benign_lats.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let benign_p99_ms =
            benign_lats[((benign_lats.len() * 99) / 100).min(benign_lats.len() - 1)];

        let poison_outcomes = tokio::task::spawn_blocking(move || {
            let mut out = Vec::with_capacity(poison_joins.len());
            for jh in poison_joins {
                let r = jh
                    .join()
                    .map_err(|_| "poison thread panicked".to_string())?;
                out.push(r);
            }
            Ok::<Vec<(f64, usize)>, String>(out)
        })
        .await
        .map_err(|e| e.to_string())??;

        let full_unmemoized_ms = poison_outcomes.first().map(|x| x.0).unwrap_or(0.0);
        let poison_chunks = poison_outcomes.first().map(|x| x.1).unwrap_or(0);
        let poison_parse_ms_all: Vec<f64> = poison_outcomes.iter().map(|x| x.0).collect();
        let final_permits = pool_sem.available_permits();
        let observed_peak_poison = peak_poison.load(Ordering::Acquire);

        Ok(json!({
            "protocol": V5_PROTOCOL,
            "suite": "C8",
            "scaling": scaling,
            "minimized_reproducer": minimized_reproducer,
            "poison_pill_watchdog": {
                "poison_payload_bytes": poison_bytes,
                "p_cores": p_cores,
                "simultaneous_poison_pills": poison_count,
                "poison_pills_quarantined": quarantined_count,
                "peak_simultaneous_poison_threads": observed_peak_poison,
                "available_permits_at_poison_onset": available_at_onset,
                "active_poison_threads_during_benign": active_poison_during_benign,
                "active_poison_threads_after_benign": active_poison_after_benign,
                "pool_permits_after_join": final_permits,
                "pool_permits_conserved": final_permits == p_cores,
                "watchdog_budget_ms": watchdog_ms,
                "status": poison_status,
                "quarantine_latency_ms": quarantine_ms,
                "full_unmemoized_parse_ms": full_unmemoized_ms,
                "all_poison_unmemoized_parse_ms": poison_parse_ms_all,
                "poison_projected_chunks": poison_chunks,
                "queued_at_onset_benign_total": onset_queued_count,
                "queued_at_onset_benign_succeeded": onset_ok,
                "queued_at_onset_benign_p99_ms": onset_p99_ms,
                "concurrent_benign_total": benign_count,
                "concurrent_benign_succeeded": benign_ok,
                "concurrent_benign_p99_ms": benign_p99_ms,
            }
        }))
    }

    async fn write_tcp_all(stream: &tokio::net::TcpStream, buf: &[u8]) -> std::io::Result<()> {
        let mut written = 0usize;
        while written < buf.len() {
            stream.writable().await?;
            match stream.try_write(&buf[written..]) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "zero tcp write",
                    ));
                }
                Ok(n) => written += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    const C7_IDLE_READ_TIMEOUT: Duration = Duration::from_secs(30);
    const C7_PARTIAL_READ_TIMEOUT: Duration = Duration::from_secs(2);
    const C7_PEER_EOF_WATCH_TIMEOUT: Duration = Duration::from_secs(30);

    fn verify_c7_auth_token(expected: Option<&str>, supplied: Option<&str>) -> bool {
        let Some(exp) = expected.filter(|s| !s.is_empty()) else {
            return true;
        };
        blake3::hash(supplied.unwrap_or("").as_bytes()) == blake3::hash(exp.as_bytes())
    }

    async fn wait_tcp_eof(stream: &tokio::net::TcpStream, pending_buf: &mut Vec<u8>) {
        wait_tcp_eof_with_timeout(stream, pending_buf, C7_PEER_EOF_WATCH_TIMEOUT).await;
    }

    async fn wait_tcp_eof_with_timeout(
        stream: &tokio::net::TcpStream,
        pending_buf: &mut Vec<u8>,
        timeout: Duration,
    ) {
        let mut scratch = [0u8; 512];
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match tokio::time::timeout_at(deadline, stream.readable()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) | Err(_) => return,
            }
            match stream.try_read(&mut scratch) {
                Ok(0) => return,
                Ok(n) => {
                    if pending_buf.len().saturating_add(n) > 65_536 {
                        pending_buf.clear();
                        return;
                    }
                    pending_buf.extend_from_slice(&scratch[..n]);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(_) => return,
            }
        }
    }

    #[derive(Default)]
    struct C7CancelRegistry {
        inflight: HashMap<(String, String), Arc<Notify>>,
        pre_cancelled: std::collections::VecDeque<(String, String)>,
    }

    struct C7CancelSlotGuard {
        registry: Arc<Mutex<C7CancelRegistry>>,
        cancel_key: (String, String),
    }

    impl Drop for C7CancelSlotGuard {
        fn drop(&mut self) {
            if !self.cancel_key.1.is_empty() {
                lock_or_recover(&self.registry)
                    .inflight
                    .remove(&self.cancel_key);
            }
        }
    }

    enum C7RetrieveOutcome {
        Completed(Result<(String, Arc<MirrorSourceContent>), String>),
        CancelledRpc,
        CancelledPeerEof,
    }

    async fn handle_c7_daemon_conn(
        stream: tokio::net::TcpStream,
        engine: Arc<MirrorEngine>,
        policy_key: Arc<MirrorPolicyKey>,
        cancels: Arc<Mutex<C7CancelRegistry>>,
        expected_auth_token: Arc<Option<String>>,
    ) {
        handle_c7_daemon_conn_with_timeouts(
            stream,
            engine,
            policy_key,
            cancels,
            expected_auth_token,
            C7_IDLE_READ_TIMEOUT,
            C7_PARTIAL_READ_TIMEOUT,
        )
        .await;
    }

    async fn handle_c7_daemon_conn_with_timeouts(
        stream: tokio::net::TcpStream,
        engine: Arc<MirrorEngine>,
        policy_key: Arc<MirrorPolicyKey>,
        cancels: Arc<Mutex<C7CancelRegistry>>,
        expected_auth_token: Arc<Option<String>>,
        idle_timeout: Duration,
        partial_timeout: Duration,
    ) {
        let _ = stream.set_nodelay(true);
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 2048];
        loop {
            let mut partial_deadline: Option<tokio::time::Instant> =
                (!buf.is_empty()).then(|| tokio::time::Instant::now() + partial_timeout);
            let line_bytes: Vec<u8> = loop {
                if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                    let mut rest = buf.split_off(pos + 1);
                    std::mem::swap(&mut buf, &mut rest);
                    rest.pop();
                    break rest;
                }
                let deadline =
                    partial_deadline.unwrap_or_else(|| tokio::time::Instant::now() + idle_timeout);
                match tokio::time::timeout_at(deadline, stream.readable()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) | Err(_) => return,
                }
                match stream.try_read(&mut chunk) {
                    Ok(0) => return,
                    Ok(n) => {
                        if buf.len() + n > 65_536 {
                            return;
                        }
                        if buf.is_empty() && n > 0 {
                            partial_deadline = Some(tokio::time::Instant::now() + partial_timeout);
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(_) => return,
                }
            };
            let Ok(req) = serde_json::from_slice::<Value>(&line_bytes) else {
                return;
            };
            let supplied_auth = req.get("auth_token").and_then(Value::as_str);
            if !verify_c7_auth_token(expected_auth_token.as_deref(), supplied_auth) {
                let mut err_out =
                    serde_json::to_vec(&json!({ "ok": false, "error": "UNAUTHORIZED" }))
                        .unwrap_or_default();
                err_out.push(b'\n');
                let _ = write_tcp_all(&stream, &err_out).await;
                return;
            }
            let op = req.get("op").and_then(Value::as_str).unwrap_or("");
            let req_id = req
                .get("request_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let tenant = req
                .get("tenant_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("tenant-default")
                .to_owned();
            if op == "stats" {
                let st = engine.cache.stats();
                let resp_val = json!({
                    "ok": true, "origin_fetches": engine.origin_fetches.load(Ordering::SeqCst),
                    "entries": st.entries, "hits": st.hits, "misses": st.misses,
                    "revalidated_304": st.revalidated_304, "retained_bytes": st.retained_bytes,
                });
                let mut out = serde_json::to_vec(&resp_val).unwrap_or_default();
                out.push(b'\n');
                if write_tcp_all(&stream, &out).await.is_err() {
                    return;
                }
                continue;
            }
            if op == "cancel" {
                if !req_id.is_empty() {
                    let cancel_key = (tenant, req_id);
                    let mut guard = lock_or_recover(&cancels);
                    if let Some(n) = guard.inflight.remove(&cancel_key) {
                        n.notify_one();
                    } else if !guard.pre_cancelled.iter().any(|k| k == &cancel_key) {
                        if guard.pre_cancelled.len() >= 256 {
                            guard.pre_cancelled.pop_front();
                        }
                        guard.pre_cancelled.push_back(cancel_key);
                    }
                }
                continue;
            }
            if op != "retrieve" {
                return;
            }
            let fixture_case = req
                .get("fixture_case")
                .and_then(Value::as_str)
                .unwrap_or("short");
            let query = req
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or("empirical retention ranking")
                .to_owned();
            let hold_ms = req.get("hold_ms").and_then(Value::as_u64).unwrap_or(0);
            let slow_origin_ms = req
                .get("slow_origin_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(10_000);
            let cancel_key = (tenant.clone(), req_id.clone());
            let notify = Arc::new(Notify::new());
            let pre_cancelled_hit = {
                let mut guard = lock_or_recover(&cancels);
                if let Some(pos) = guard.pre_cancelled.iter().position(|k| k == &cancel_key) {
                    guard.pre_cancelled.remove(pos);
                    true
                } else {
                    if !req_id.is_empty() {
                        guard
                            .inflight
                            .insert(cancel_key.clone(), Arc::clone(&notify));
                    }
                    false
                }
            };
            let _slot_guard = C7CancelSlotGuard {
                registry: Arc::clone(&cancels),
                cancel_key,
            };
            let url = if slow_origin_ms > 0 {
                let slug_src = query
                    .strip_prefix("c7-shared-slow:")
                    .unwrap_or(req_id.as_str());
                let safe_id: String = slug_src
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                    .take(64)
                    .collect();
                format!(
                    "https://origin.athena.test/g17c/doc/c7_slow_{safe_id}?links=6&paragraphs=6&delay_ms={slow_origin_ms}"
                )
            } else if fixture_case == "long" {
                "https://origin.athena.test/g17c/doc/c7_long?links=16&paragraphs=24".to_owned()
            } else {
                "https://origin.athena.test/g17c/doc/c7_short?links=6&paragraphs=6".to_owned()
            };
            let skey = MirrorSourceKey {
                url,
                tenant_partition: tenant,
                policy: Arc::clone(&policy_key),
            };
            let outcome = if pre_cancelled_hit {
                C7RetrieveOutcome::CancelledRpc
            } else {
                let retrieve_fut = async {
                    if hold_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(hold_ms.min(10_000))).await;
                    }
                    engine
                        .retrieve_aae(skey, &query, LinkMode::HighlightedOnly)
                        .await
                };
                tokio::select! {
                    res = retrieve_fut => C7RetrieveOutcome::Completed(res),
                    _ = notify.notified() => C7RetrieveOutcome::CancelledRpc,
                    _ = wait_tcp_eof(&stream, &mut buf) => C7RetrieveOutcome::CancelledPeerEof,
                }
            };
            drop(_slot_guard);
            let resp_val = match outcome {
                C7RetrieveOutcome::Completed(Ok((aae, _))) => {
                    json!({ "ok": true, "aae_jsonl": aae })
                }
                C7RetrieveOutcome::Completed(Err(err)) => json!({ "ok": false, "error": err }),
                C7RetrieveOutcome::CancelledRpc => {
                    json!({ "ok": false, "error": "CORE_PROBE_CANCELLED" })
                }
                C7RetrieveOutcome::CancelledPeerEof => return,
            };
            let mut out = serde_json::to_vec(&resp_val).unwrap_or_default();
            out.push(b'\n');
            if write_tcp_all(&stream, &out).await.is_err() {
                return;
            }
        }
    }

    pub fn run_c7_persistent_engine_daemon(
        port: u16,
        origin_addr: &str,
        ca_pem_path: &str,
    ) -> Result<(), String> {
        let addr: SocketAddr = origin_addr.parse().map_err(|e| format!("addr: {e}"))?;
        let expected_auth_token = Arc::new(
            std::env::var("ATHENA_L03_AUTH_TOKEN")
                .ok()
                .filter(|s| !s.is_empty()),
        );
        let _ = athena_core_v2::network::initialize_tls_provider();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .max_blocking_threads(16)
            .enable_all()
            .build()
            .map_err(|e| format!("c7 daemon runtime failed: {e}"))?;
        runtime.block_on(async move {
            let client = build_h2_origin_client(addr, ca_pem_path, Duration::from_secs(5), "origin.athena.test")?;
            let engine = Arc::new(MirrorEngine::new(client, CacheConfig { max_entries: 256, max_bytes: 16 * 1024 * 1024, ttl: Duration::from_secs(300) }));
            let pkey = Arc::new(MirrorPolicyKey::from(&FetchPolicy::for_host("origin.athena.test")));
            let cancels: Arc<Mutex<C7CancelRegistry>> = Arc::new(Mutex::new(C7CancelRegistry::default()));
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.map_err(|e| format!("bind c7 daemon: {e}"))?;
            let local_addr = listener.local_addr().map_err(|e| e.to_string())?;
            println!("{}", json!({ "listening_addr": local_addr.to_string() }));
            use std::io::Write;
            let _ = std::io::stdout().flush();
            let shutdown = Arc::new(Notify::new());
            let shutdown_stdin = Arc::clone(&shutdown);
            std::thread::spawn(move || {
                use std::io::Read;
                let mut sink = [0u8; 64];
                while let Ok(n) = std::io::stdin().read(&mut sink) { if n == 0 { break; } }
                shutdown_stdin.notify_one();
            });
            loop {
                tokio::select! {
                    _ = shutdown.notified() => break,
                    acc = listener.accept() => {
                        let Ok((stream, _)) = acc else { continue; };
                        tokio::spawn(handle_c7_daemon_conn(stream, Arc::clone(&engine), Arc::clone(&pkey), Arc::clone(&cancels), Arc::clone(&expected_auth_token)));
                    }
                }
            }
            Ok(())
        })
    }

    pub fn execute_v5(raw_bytes: &[u8]) -> Result<Value, String> {
        let input: V5Input = serde_json::from_slice(raw_bytes)
            .map_err(|e| format!("v5 input JSON rejected: {e}"))?;
        if input.protocol != V5_PROTOCOL {
            return Err(format!("unsupported v5 protocol {}", input.protocol));
        }
        let _ = athena_core_v2::network::initialize_tls_provider();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(8)
            .max_blocking_threads(32)
            .enable_all()
            .build()
            .map_err(|e| format!("v5 runtime build failed: {e}"))?;
        runtime.block_on(async move {
            match input.suite.as_str() {
                "C1" => run_suite_c1(&input).await,
                "C2" => run_suite_c2(&input).await,
                "C3" => run_suite_c3(&input).await,
                "C4" => run_suite_c4(&input).await,
                "C5" => run_suite_c5(&input).await,
                "C6" => run_suite_c6(&input).await,
                "C8" => run_suite_c8(&input).await,
                other => Err(format!("unknown v5 suite '{other}'")),
            }
        })
    }

    #[cfg(test)]
    mod tests {
        use super::{StreamingGzipBoundedDecoder, generate_hawkes_arrivals_with_burn_in};
        use athena_core_v2::network::{ContentEncodingMode, FetchError, decode_content_encoding};

        fn make_stored_gzip_member(payload: &[u8]) -> Vec<u8> {
            assert!(payload.len() <= 65_535);
            let mut out = Vec::with_capacity(10 + 5 + payload.len() + 8);
            out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);
            out.push(0x01);
            let len = payload.len() as u16;
            let nlen = !len;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&nlen.to_le_bytes());
            out.extend_from_slice(payload);
            let mut crc = 0xffff_ffffu32;
            for &b in payload {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    let mask = (crc & 1).wrapping_neg();
                    crc = (crc >> 1) ^ (0xedb8_8320u32 & mask);
                }
            }
            crc = !crc;
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out
        }

        #[test]
        fn streaming_gzip_verifies_crc_isize_truncation_and_multi_member_large_chunks() {
            let mut multi_wire = Vec::new();
            let mut expected_plain = Vec::new();
            for idx in 0..6usize {
                let segment = vec![b'A' + (idx as u8); 50_000];
                multi_wire.extend_from_slice(&make_stored_gzip_member(&segment));
                expected_plain.extend_from_slice(&segment);
            }
            assert!(multi_wire.len() > 262_144);
            let oracle =
                decode_content_encoding(&multi_wire, ContentEncodingMode::Gzip, 512_000).unwrap();
            assert_eq!(oracle.as_ref(), expected_plain.as_slice());

            let mut dec_full = StreamingGzipBoundedDecoder::new(512_000).unwrap();
            dec_full.feed_chunk(&multi_wire).unwrap();
            assert_eq!(
                dec_full.finish().unwrap().as_ref(),
                expected_plain.as_slice()
            );

            let small_wire = make_stored_gzip_member(b"streaming-rfc1952-boundary-oracle");
            let mut dec_prime = StreamingGzipBoundedDecoder::new(1024).unwrap();
            for ch in small_wire.chunks(7) {
                dec_prime.feed_chunk(ch).unwrap();
            }
            assert_eq!(
                dec_prime.finish().unwrap().as_ref(),
                b"streaming-rfc1952-boundary-oracle"
            );

            let mut bad_crc = small_wire.clone();
            let crc_idx = bad_crc.len() - 8;
            bad_crc[crc_idx] ^= 0x5a;
            let mut dec_bad_crc = StreamingGzipBoundedDecoder::new(1024).unwrap();
            assert!(matches!(
                dec_bad_crc.feed_chunk(&bad_crc),
                Err(FetchError::UnsupportedContentEncoding)
            ));

            let mut bad_isize = small_wire.clone();
            let isize_idx = bad_isize.len() - 4;
            bad_isize[isize_idx] = bad_isize[isize_idx].wrapping_add(1);
            let mut dec_bad_isize = StreamingGzipBoundedDecoder::new(1024).unwrap();
            assert!(matches!(
                dec_bad_isize.feed_chunk(&bad_isize),
                Err(FetchError::UnsupportedContentEncoding)
            ));

            for cut in [5usize, small_wire.len() - 1, small_wire.len() - 9] {
                let mut dec_trunc = StreamingGzipBoundedDecoder::new(1024).unwrap();
                dec_trunc.feed_chunk(&small_wire[..cut]).unwrap();
                assert!(matches!(
                    dec_trunc.finish(),
                    Err(FetchError::UnsupportedContentEncoding)
                ));
            }

            let mut dec_cap = StreamingGzipBoundedDecoder::new(65_536).unwrap();
            let mut hit_too_large = false;
            for ch in multi_wire.chunks(4096) {
                if matches!(dec_cap.feed_chunk(ch), Err(FetchError::TooLarge)) {
                    hit_too_large = true;
                    break;
                }
            }
            assert!(hit_too_large);
            assert!(dec_cap.inflated_len() <= 65_536);
        }

        #[test]
        fn hawkes_time_horizon_burn_in_eliminates_palm_origin_spike() {
            let lambda_hz = 40_000.0;
            let eta = 0.92;
            let mu_hz = lambda_hz * (1.0 - eta);
            let beta_hz = 8_000.0;
            let alpha_hz = beta_hz * eta;
            let window_s = 0.002;
            let seeds = 64u64;
            let mut total_early = 0usize;
            for s in 0..seeds {
                let (arr, burned) = generate_hawkes_arrivals_with_burn_in(
                    10_000 + s,
                    512,
                    mu_hz,
                    alpha_hz,
                    beta_hz,
                );
                assert!(burned >= 4_096);
                total_early += arr.iter().take_while(|&&t| t < 2_000_000).count();
            }
            let empirical_origin_hz = (total_early as f64) / ((seeds as f64) * window_s);
            assert!(
                (28_000.0..=54_000.0).contains(&empirical_origin_hz),
                "unexpected initial rate {empirical_origin_hz} Hz vs stationary {lambda_hz} Hz"
            );
        }

        #[test]
        fn mirror_source_cache_enforces_concurrent_capacity_bounds() {
            use super::{
                CacheConfig, MirrorPolicyKey, MirrorSourceCache, MirrorSourceContent,
                MirrorSourceKey,
            };
            use athena_core_v2::network::FetchPolicy;
            use athena_core_v2::projection::{ParseLimits, parse_html_with_limits};
            use std::sync::{Arc, OnceLock, atomic::AtomicUsize};
            use std::time::Duration;

            let page = Arc::new(
                parse_html_with_limits(
                    "<html><body><main><p>cache</p></main></body></html>",
                    &url::Url::parse("https://origin.athena.test/p").expect("url"),
                    ParseLimits::default(),
                )
                .expect("page"),
            );
            let cache = Arc::new(MirrorSourceCache::new(CacheConfig {
                max_entries: 12,
                max_bytes: 2_048,
                ttl: Duration::from_secs(60),
            }));
            let pkey = Arc::new(MirrorPolicyKey::from(&FetchPolicy::for_host(
                "origin.athena.test",
            )));

            std::thread::scope(|scope| {
                for tid in 0..8usize {
                    let cache_ref = Arc::clone(&cache);
                    let page_ref = Arc::clone(&page);
                    let pkey_ref = Arc::clone(&pkey);
                    scope.spawn(move || {
                        for iter in 0..40usize {
                            let key = MirrorSourceKey {
                                url: format!("https://origin.athena.test/doc/{tid}/{iter}"),
                                tenant_partition: format!("t-{tid}"),
                                policy: Arc::clone(&pkey_ref),
                            };
                            let content = Arc::new(MirrorSourceContent {
                                page: Arc::clone(&page_ref),
                                prepared_rank: Arc::new(OnceLock::new()),
                                query_evaluations: Arc::new(AtomicUsize::new(0)),
                                etag: None,
                                links_extracted: false,
                                status: 200,
                                bytes_downloaded: 128,
                                observed_at_ms: 1_700_000_000_000,
                                approx_bytes: 256,
                            });
                            cache_ref.insert(key, content);
                            let stats = cache_ref.stats();
                            assert!(stats.entries <= 12);
                            assert!(stats.retained_bytes <= 2_048);
                        }
                    });
                }
            });
            assert!(cache.evict_oldest_across_shards());
        }

        #[test]
        fn mirror_engine_skips_caching_non_2xx_origin_responses() {
            use super::{CacheConfig, LinkMode, MirrorEngine, MirrorPolicyKey, MirrorSourceKey};
            use athena_core_v2::network::FetchPolicy;
            use std::sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            };
            use std::time::Duration;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("rt");
            rt.block_on(async {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let call_num = Arc::new(AtomicUsize::new(0));
            let call_clone = Arc::clone(&call_num);
            let srv = tokio::spawn(async move {
                for _ in 0..2 {
                    let (mut sock, _) = listener.accept().await.expect("accept");
                    let mut req_buf = [0_u8; 1024];
                    let _ = sock.read(&mut req_buf).await;
                    let idx = call_clone.fetch_add(1, Ordering::SeqCst);
                    let resp = if idx == 0 {
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 27\r\nConnection: close\r\n\r\n<html><body>503</body></html>"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 26\r\nConnection: close\r\n\r\n<html><body>ok</body></html>"
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });

            let client = reqwest::Client::builder().no_proxy().build().expect("client");
            let engine = MirrorEngine::new(client, CacheConfig { max_entries: 16, max_bytes: 1024 * 1024, ttl: Duration::from_secs(60) });
            let pkey = Arc::new(MirrorPolicyKey::from(&FetchPolicy::for_host("127.0.0.1")));
            let skey = MirrorSourceKey { url: format!("http://127.0.0.1:{}/doc", addr.port()), tenant_partition: "t-a".to_string(), policy: pkey };
            let _ = engine.retrieve_aae(skey.clone(), "ok", LinkMode::HighlightedOnly).await.expect("first fetch");
            assert_eq!(engine.cache.stats().entries, 0, "503 must not be cached");
            let _ = engine.retrieve_aae(skey, "ok", LinkMode::HighlightedOnly).await.expect("second fetch");
            assert_eq!(engine.cache.stats().entries, 1, "200 must be cached");
            assert_eq!(engine.origin_fetches.load(Ordering::SeqCst), 2);
            srv.await.expect("srv");
        });
        }

        #[test]
        fn c7_daemon_enforces_auth_tenant_cancel_isolation_and_read_timeouts() {
            use super::{
                C7CancelRegistry, CacheConfig, MirrorEngine, MirrorPolicyKey,
                handle_c7_daemon_conn_with_timeouts, verify_c7_auth_token,
                wait_tcp_eof_with_timeout,
            };
            use athena_core_v2::network::FetchPolicy;
            use std::sync::{Arc, Mutex};
            use std::time::Duration;
            use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

            assert!(verify_c7_auth_token(None, None));
            assert!(verify_c7_auth_token(Some("abc"), Some("abc")));
            assert!(!verify_c7_auth_token(Some("abc"), Some("abcd")));
            assert!(!verify_c7_auth_token(Some("abc"), None));

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("rt");
            rt.block_on(async {
            let client = reqwest::Client::builder().no_proxy().build().expect("client");
            let engine = Arc::new(MirrorEngine::new(client, CacheConfig { max_entries: 16, max_bytes: 1024 * 1024, ttl: Duration::from_secs(60) }));
            let pkey = Arc::new(MirrorPolicyKey::from(&FetchPolicy::for_host("127.0.0.1")));
            let cancels = Arc::new(Mutex::new(C7CancelRegistry::default()));
            let auth = Arc::new(Some("secret-c7".to_string()));
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let acc_task = tokio::spawn({
                let engine = Arc::clone(&engine);
                let pkey = Arc::clone(&pkey);
                let cancels = Arc::clone(&cancels);
                let auth = Arc::clone(&auth);
                async move {
                    for _ in 0..4 {
                        if let Ok((sock, _)) = listener.accept().await {
                            tokio::spawn(handle_c7_daemon_conn_with_timeouts(
                                sock, Arc::clone(&engine), Arc::clone(&pkey), Arc::clone(&cancels), Arc::clone(&auth),
                                Duration::from_millis(500), Duration::from_millis(120),
                            ));
                        }
                    }
                }
            });

            let mut s1 = tokio::net::TcpStream::connect(addr).await.expect("c1");
            s1.write_all(b"{\"op\":\"stats\",\"auth_token\":\"wrong\"}\n").await.expect("w1");
            let mut line = String::new();
            tokio::io::BufReader::new(s1).read_line(&mut line).await.expect("r1");
            assert!(line.contains("UNAUTHORIZED"));

            let mut s2 = tokio::net::TcpStream::connect(addr).await.expect("c2");
            s2.write_all(b"{\"op\":\"stats\"").await.expect("w2");
            let mut tmp = [0_u8; 32];
            let closed = tokio::time::timeout(Duration::from_millis(800), s2.read(&mut tmp)).await.expect("partial timeout");
            assert!(matches!(closed, Ok(0) | Err(_)));

            let mut s3 = tokio::net::TcpStream::connect(addr).await.expect("c3");
            s3.write_all(b"{\"op\":\"cancel\",\"request_id\":\"shared-r\",\"tenant_id\":\"tenant-a\",\"auth_token\":\"secret-c7\"}\n").await.expect("w3");
            s3.write_all(b"{\"op\":\"cancel\",\"request_id\":\"shared-r\",\"tenant_id\":\"tenant-b\",\"auth_token\":\"secret-c7\"}\n").await.expect("w3b");
            tokio::time::sleep(Duration::from_millis(40)).await;
            s3.write_all(b"{\"op\":\"retrieve\",\"request_id\":\"shared-r\",\"tenant_id\":\"tenant-b\",\"auth_token\":\"secret-c7\"}\n").await.expect("w3r");
            let mut line3 = String::new();
            tokio::io::BufReader::new(s3).read_line(&mut line3).await.expect("r3");
            assert!(line3.contains("CORE_PROBE_CANCELLED"));
            assert!(cancels.lock().expect("lock").pre_cancelled.contains(&("tenant-a".to_string(), "shared-r".to_string())));

            let l_eof = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.expect("leof");
            let _keep_open = tokio::net::TcpStream::connect(l_eof.local_addr().expect("a")).await.expect("connect eof");
            let (srv_eof, _) = l_eof.accept().await.expect("accept eof");
            let mut pbuf = Vec::new();
            tokio::time::timeout(Duration::from_millis(500), wait_tcp_eof_with_timeout(&srv_eof, &mut pbuf, Duration::from_millis(80))).await.expect("eof timeout");
            acc_task.abort();
        });
        }
    }
}
