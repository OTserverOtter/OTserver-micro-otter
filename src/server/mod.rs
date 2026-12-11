//! Mandatory Post-Quantum HTTPS server for OTserver Micro-Otter.
//!
//! Enforces:
//! - Pre-TLS IP CIDR allowlist (`access_control`)
//! - Per-IP connection/handshake rate limiting
//! - Bounded concurrency (`server.max_connections` semaphore)
//! - Mandatory PQ-TLS 1.3 (`X25519MLKEM768` + `ML-DSA-65` + AES-256-GCM/ChaCha20-Poly1305)
//! - HTTP/1.1 keep-alive with `max_header_bytes` and `request_timeout_ms`
//! - Strictly read-only `GET`/`HEAD` API served exclusively from [`InventoryCache`]

pub mod access_control;
pub mod auth;
pub mod certificates;
pub mod compression;
pub mod routes;
pub mod tls;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::cache::InventoryCache;
use crate::config::{Config, ConfigError};
use crate::server::access_control::{IpAllowlist, normalize_ip};
use crate::server::auth::{AuthError, Authenticator};
use crate::server::certificates::{
    CertificateError, CertificateInfo, load_or_generate_server_cert,
};
use crate::server::routes::{RouterState, handle_request};
use crate::server::tls::{TlsError, build_server_tls_config};

/// Default per-IP connection/handshake rate limit: max connections within the sliding window.
const DEFAULT_CONN_RATE_LIMIT: usize = 120;

/// Sliding window duration for per-IP connection/handshake rate limiting.
const DEFAULT_CONN_RATE_WINDOW: Duration = Duration::from_secs(10);

/// Hard upper bound on distinct client IPs tracked simultaneously in [`IpRateLimiter`].
const MAX_TRACKED_CONN_IPS: usize = 4096;

/// Server startup and binding errors.
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),

    #[error("certificate error: {0}")]
    Certificate(#[from] CertificateError),

    #[error("TLS configuration error: {0}")]
    Tls(#[from] TlsError),

    #[error("authentication initialization error: {0}")]
    Auth(#[from] AuthError),

    #[error("failed to bind TCP listener on '{addr}': {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    #[error("no TCP listeners could be bound")]
    NoListeners,
}

/// Simple sliding-window per-IP connection/handshake rate limiter.
struct IpRateLimiter {
    window: Duration,
    max_per_window: usize,
    hits: Mutex<HashMap<IpAddr, Vec<Instant>>>,
}

impl IpRateLimiter {
    fn new(max_per_window: usize, window: Duration) -> Self {
        Self {
            window,
            max_per_window,
            hits: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, peer_ip: IpAddr) -> bool {
        let ip = normalize_ip(peer_ip);
        let now = Instant::now();
        let mut guard = self.hits.lock().expect("conn rate limiter poisoned");
        if guard.len() >= MAX_TRACKED_CONN_IPS && !guard.contains_key(&ip) {
            guard.retain(|_, v| {
                v.retain(|t| now.saturating_duration_since(*t) < self.window);
                !v.is_empty()
            });
            if guard.capacity() > MAX_TRACKED_CONN_IPS * 2
                && guard.len() <= MAX_TRACKED_CONN_IPS / 2
            {
                guard.shrink_to_fit();
            }
            // Fail closed if table is still saturated by active distinct IPs within the window.
            if guard.len() >= MAX_TRACKED_CONN_IPS {
                return false;
            }
        }
        let entries = guard.entry(ip).or_default();
        entries.retain(|t| now.saturating_duration_since(*t) < self.window);
        if entries.len() >= self.max_per_window {
            false
        } else {
            entries.push(now);
            true
        }
    }
}

/// Bound, ready-to-serve PQ-HTTPS server instance.
pub struct HttpsServer {
    listeners: Vec<TcpListener>,
    local_addrs: Vec<SocketAddr>,
    cert_info: CertificateInfo,
    tls_acceptor: TlsAcceptor,
    allowlist: Arc<IpAllowlist>,
    router_state: Arc<RouterState>,
    max_connections: usize,
    request_timeout: Duration,
    max_header_bytes: usize,
}

/// Handle to a running [`HttpsServer`] supporting graceful shutdown.
pub struct ServerHandle {
    local_addrs: Vec<SocketAddr>,
    cert_info: CertificateInfo,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl ServerHandle {
    /// Returns all bound socket addresses (useful when binding ephemeral port `0`).
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Returns metadata for the active ML-DSA-65 server certificate.
    pub fn cert_info(&self) -> &CertificateInfo {
        &self.cert_info
    }

    /// Signals all accept loops to stop and awaits their completion.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

impl HttpsServer {
    /// Validates configuration, loads/generates the ML-DSA-65 server certificate, builds the
    /// strict PQ-TLS 1.3 configuration, and binds all configured TCP listeners.
    pub async fn bind(
        config: Arc<Config>,
        cache: Arc<InventoryCache>,
        state_dir: &Path,
    ) -> Result<Self, ServerError> {
        Self::bind_with_port_override(config, cache, state_dir, None).await
    }

    /// Same as [`HttpsServer::bind`], allowing an optional port override (e.g., `Some(0)` in
    /// integration tests for OS-assigned ephemeral ports while keeping `config.validate()` strict).
    pub async fn bind_with_port_override(
        config: Arc<Config>,
        cache: Arc<InventoryCache>,
        state_dir: &Path,
        port_override: Option<u16>,
    ) -> Result<Self, ServerError> {
        config.validate()?;

        if let Some(warning) = config.low_security_warning_message() {
            warn!("{warning}");
        }

        let cert_material =
            load_or_generate_server_cert(&config.tls, state_dir, &config.server.listen_addresses)?;
        let cert_info = cert_material.info.clone();

        let tls_config = build_server_tls_config(&config, &cert_material)?;
        let tls_acceptor = TlsAcceptor::from(tls_config);

        let allowed_nets = config.parsed_allowed_networks()?;
        let allowlist = Arc::new(IpAllowlist::new(allowed_nets));
        let authenticator = Arc::new(Authenticator::from_config(&config.authentication)?);

        let port = port_override.unwrap_or(config.server.port);
        let mut listeners = Vec::new();
        let mut local_addrs = Vec::new();
        let mut wildcard_bound = false;

        for addr_str in &config.server.listen_addresses {
            let ip = IpAddr::from_str(addr_str).map_err(|_| {
                ServerError::Config(ConfigError::Validation(format!(
                    "invalid listen address '{addr_str}'"
                )))
            })?;
            let sock = SocketAddr::new(ip, port);
            match TcpListener::bind(sock).await {
                Ok(listener) => {
                    let actual = listener
                        .local_addr()
                        .map_err(|source| ServerError::Bind { addr: sock, source })?;
                    if ip.is_unspecified() {
                        wildcard_bound = true;
                    }
                    info!(listen_addr = %actual, "PQ-HTTPS listener bound");
                    local_addrs.push(actual);
                    listeners.push(listener);
                }
                Err(err)
                    if ip.is_unspecified()
                        && wildcard_bound
                        && err.kind() == std::io::ErrorKind::AddrInUse =>
                {
                    // Dual-stack wildcard socket already covers both IPv4 and IPv6 on this OS.
                    debug!(
                        addr = %sock,
                        "skipping redundant wildcard listener already covered by dual-stack socket"
                    );
                }
                Err(source) => {
                    return Err(ServerError::Bind { addr: sock, source });
                }
            }
        }

        if listeners.is_empty() {
            return Err(ServerError::NoListeners);
        }

        let router_state = Arc::new(RouterState {
            cache,
            authenticator,
            compression_enabled: config.server.compression,
            max_header_bytes: config.server.max_header_bytes,
        });

        Ok(Self {
            listeners,
            local_addrs,
            cert_info,
            tls_acceptor,
            allowlist,
            router_state,
            max_connections: config.server.max_connections,
            request_timeout: Duration::from_millis(config.server.request_timeout_ms),
            max_header_bytes: config.server.max_header_bytes,
        })
    }

    /// Returns all bound socket addresses.
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Returns metadata for the active ML-DSA-65 server certificate.
    pub fn cert_info(&self) -> &CertificateInfo {
        &self.cert_info
    }

    /// Starts accepting connections on all bound listeners in background Tokio tasks.
    pub fn start(self) -> ServerHandle {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let conn_semaphore = Arc::new(Semaphore::new(self.max_connections));
        let rate_limiter = Arc::new(IpRateLimiter::new(
            DEFAULT_CONN_RATE_LIMIT,
            DEFAULT_CONN_RATE_WINDOW,
        ));

        let mut tasks = Vec::with_capacity(self.listeners.len());
        for listener in self.listeners {
            let mut rx = shutdown_rx.clone();
            let acceptor = self.tls_acceptor.clone();
            let allowlist = self.allowlist.clone();
            let router_state = self.router_state.clone();
            let semaphore = conn_semaphore.clone();
            let limiter = rate_limiter.clone();
            let request_timeout = self.request_timeout;
            let max_header_bytes = self.max_header_bytes;

            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = rx.changed() => {
                            if changed.is_err() || *rx.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            let (tcp_stream, peer_addr) = match accepted {
                                Ok(pair) => pair,
                                Err(err) => {
                                    warn!(error = %err, "TCP accept error");
                                    continue;
                                }
                            };

                            let peer_ip = peer_addr.ip();

                            // 1. Pre-TLS CIDR allowlist enforcement (never trust HTTP forwarding headers)
                            if !allowlist.is_allowed(peer_ip) {
                                debug!(peer = %peer_ip, "rejected TCP connection outside allowed_networks before TLS");
                                drop(tcp_stream);
                                continue;
                            }

                            // 2. Per-IP connection/handshake rate limit
                            if !limiter.allow(peer_ip) {
                                warn!(peer = %peer_ip, "rate-limited TCP connection before TLS handshake");
                                drop(tcp_stream);
                                continue;
                            }

                            // 3. Global max_connections semaphore
                            let permit = match semaphore.clone().try_acquire_owned() {
                                Ok(p) => p,
                                Err(_) => {
                                    warn!(peer = %peer_ip, "max_connections reached; shedding connection");
                                    drop(tcp_stream);
                                    continue;
                                }
                            };

                            let acceptor = acceptor.clone();
                            let router_state = router_state.clone();
                            let mut conn_shutdown = rx.clone();

                            tokio::spawn(async move {
                                let _permit = permit;
                                let _ = tcp_stream.set_nodelay(true);

                                // 4. Bounded PQ-TLS 1.3 handshake
                                let tls_stream = match tokio::time::timeout(
                                    request_timeout,
                                    acceptor.accept(tcp_stream),
                                ).await {
                                    Ok(Ok(stream)) => stream,
                                    Ok(Err(err)) => {
                                        debug!(peer = %peer_ip, error = %err, "PQ-TLS handshake rejected");
                                        return;
                                    }
                                    Err(_) => {
                                        debug!(peer = %peer_ip, "PQ-TLS handshake timed out");
                                        return;
                                    }
                                };

                                // 5. HTTP/1.1 connection with keep-alive, header size & timeout limits
                                let io = TokioIo::new(tls_stream);
                                let service = service_fn(move |req| {
                                    let state = router_state.clone();
                                    async move {
                                        Ok::<_, std::convert::Infallible>(
                                            handle_request(req, peer_ip, state).await,
                                        )
                                    }
                                });

                                let mut builder = http1::Builder::new();
                                builder
                                    .timer(TokioTimer::new())
                                    .keep_alive(true)
                                    .max_buf_size(max_header_bytes.max(8192))
                                    .header_read_timeout(request_timeout);

                                let conn = builder.serve_connection(io, service);
                                tokio::pin!(conn);

                                tokio::select! {
                                    res = &mut conn => {
                                        if let Err(err) = res {
                                            debug!(peer = %peer_ip, error = %err, "HTTP/1.1 connection ended");
                                        }
                                    }
                                    _ = conn_shutdown.changed() => {
                                        conn.as_mut().graceful_shutdown();
                                    }
                                }
                            });
                        }
                    }
                }
            });

            tasks.push(task);
        }

        ServerHandle {
            local_addrs: self.local_addrs,
            cert_info: self.cert_info,
            shutdown_tx,
            tasks,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn conn_rate_limiter_enforces_hard_ip_cap() {
        let limiter = IpRateLimiter::new(5, Duration::from_secs(60));
        for i in 0..MAX_TRACKED_CONN_IPS as u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            assert!(limiter.allow(ip));
        }
        // Distinct IP beyond hard cap is shed without growing the map
        let overflow_ip = IpAddr::V4(Ipv4Addr::from(0x0b00_0001));
        assert!(!limiter.allow(overflow_ip));
        assert_eq!(limiter.hits.lock().unwrap().len(), MAX_TRACKED_CONN_IPS);
    }
}
