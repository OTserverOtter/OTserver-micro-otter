//! Background Tokio collection scheduler with per-collector intervals,
//! randomized jitter for expensive collectors, bounded startup collection,
//! and atomic [`InventoryCache`] updates.

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use rand::Rng;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::cache::InventoryCache;
use crate::collectors::Collector;
use crate::config::{Config, SourceConfig};

/// Tuning parameters for [`InventoryScheduler`].
#[derive(Debug, Clone)]
pub struct SchedulerConfig {
    /// Maximum time [`InventoryScheduler::start`] waits for initial collector runs
    /// before returning (unfinished collectors continue in the background as `pending`).
    pub startup_timeout: Duration,
    /// Maximum per-run execution timeout for any single collector.
    pub collector_timeout: Duration,
    /// Maximum randomized jitter ratio (e.g. `0.10` = ±10%) applied to expensive collectors.
    pub expensive_jitter_ratio: f64,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            startup_timeout: Duration::from_secs(5),
            collector_timeout: Duration::from_secs(30),
            expensive_jitter_ratio: 0.10,
        }
    }
}

/// Handle to running background scheduler tasks, supporting graceful shutdown.
pub struct SchedulerHandle {
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl SchedulerHandle {
    /// Signals all background scheduler tasks to stop and awaits their completion.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

/// Coordinates periodic background inventory collection and override/custom refreshes.
pub struct InventoryScheduler {
    config: Arc<Config>,
    cache: Arc<InventoryCache>,
    collectors: Vec<Arc<dyn Collector>>,
    scheduler_config: SchedulerConfig,
}

impl InventoryScheduler {
    /// Creates a new scheduler for the given collectors and cache.
    pub fn new(
        config: Arc<Config>,
        cache: Arc<InventoryCache>,
        collectors: Vec<Arc<dyn Collector>>,
        scheduler_config: SchedulerConfig,
    ) -> Self {
        Self {
            config,
            cache,
            collectors,
            scheduler_config,
        }
    }

    /// Starts all enabled collector loops and performs a bounded initial collection pass.
    ///
    /// Returns within `scheduler_config.startup_timeout` even if slow collectors are still
    /// running; those collectors remain in `pending` state until their first run finishes.
    pub async fn start(self) -> SchedulerHandle {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();
        let mut initial_waiters = Vec::new();

        for collector in self.collectors {
            let section = collector.section();
            let Some(sched) = self.config.collection.schedule_for(section) else {
                continue;
            };
            if !sched.enabled {
                debug!(collector = %section, "collector disabled by configuration");
                continue;
            }

            let interval = Duration::from_secs(sched.interval_seconds.max(1));
            let cache = Arc::clone(&self.cache);
            let mut rx = shutdown_rx.clone();
            let collector_timeout = self.scheduler_config.collector_timeout;
            let jitter_ratio = self.scheduler_config.expensive_jitter_ratio;
            let (init_tx, init_rx) = oneshot::channel();
            initial_waiters.push(init_rx);

            let handle = tokio::spawn(async move {
                // Initial collection pass
                run_collector_once(&collector, &cache, collector_timeout).await;
                let _ = init_tx.send(());

                // Periodic collection loop
                loop {
                    let delay =
                        compute_next_delay(interval, collector.is_expensive(), jitter_ratio);
                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() {
                                debug!(collector = %section, "collector task shutting down");
                                break;
                            }
                        }
                        _ = tokio::time::sleep(delay) => {
                            run_collector_once(&collector, &cache, collector_timeout).await;
                        }
                    }
                }
            });

            tasks.push(handle);
        }

        // Periodic refresh for dynamic file/command overrides & custom sources
        if let Some(refresh_interval) = min_dynamic_source_interval(&self.config) {
            let cache = Arc::clone(&self.cache);
            let mut rx = shutdown_rx.clone();
            let handle = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(refresh_interval) => {
                            cache.refresh_overrides().await;
                        }
                    }
                }
            });
            tasks.push(handle);
        }

        // Wait up to startup_timeout for initial collectors to finish
        if !initial_waiters.is_empty() {
            let wait_all = async move {
                for waiter in initial_waiters {
                    let _ = waiter.await;
                }
            };
            if tokio::time::timeout(self.scheduler_config.startup_timeout, wait_all)
                .await
                .is_err()
            {
                info!(
                    timeout_ms = self.scheduler_config.startup_timeout.as_millis() as u64,
                    "startup initial collection bound reached; remaining collectors continue in background as pending"
                );
            }
        } else {
            // Even when no collectors are enabled, assemble initial static overrides/custom fields
            self.cache.refresh_overrides().await;
        }

        SchedulerHandle { shutdown_tx, tasks }
    }
}

async fn run_collector_once(
    collector: &Arc<dyn Collector>,
    cache: &Arc<InventoryCache>,
    timeout: Duration,
) {
    let section = collector.section();
    let attempt_time = Utc::now();
    let start = Instant::now();

    let result = tokio::time::timeout(timeout, collector.collect()).await;
    let duration_ms = start.elapsed().as_millis() as u64;

    match result {
        Ok(Ok(output)) => {
            cache
                .record_collector_success(section, output, attempt_time, duration_ms)
                .await;
        }
        Ok(Err(err)) => {
            let msg = err.sanitized();
            warn!(collector = %section, duration_ms, error = %msg, "collector failed");
            cache
                .record_collector_failure(section, &msg, attempt_time, duration_ms)
                .await;
        }
        Err(_) => {
            let msg = format!("collector timed out after {} ms", timeout.as_millis());
            warn!(collector = %section, duration_ms, error = %msg, "collector timed out");
            cache
                .record_collector_failure(section, &msg, attempt_time, duration_ms)
                .await;
        }
    }
}

/// Computes the next sleep duration, adding randomized jitter for expensive collectors.
pub fn compute_next_delay(base: Duration, is_expensive: bool, jitter_ratio: f64) -> Duration {
    if !is_expensive || jitter_ratio <= 0.0 {
        return base;
    }
    let ratio = jitter_ratio.clamp(0.0, 0.5);
    let base_ms = base.as_millis() as f64;
    let delta_ms = base_ms * ratio;
    let mut rng = rand::thread_rng();
    let offset = rng.gen_range(-delta_ms..=delta_ms);
    let final_ms = (base_ms + offset).max(100.0) as u64;
    Duration::from_millis(final_ms)
}

/// Finds the smallest configured `interval_seconds` among file/command custom and override sources.
fn min_dynamic_source_interval(config: &Config) -> Option<Duration> {
    let mut min_secs: Option<u64> = None;
    for source in config.overrides.values().chain(config.custom.values()) {
        let secs = match source {
            SourceConfig::Static { .. } => None,
            SourceConfig::File {
                interval_seconds, ..
            }
            | SourceConfig::Command {
                interval_seconds, ..
            } => Some(interval_seconds.unwrap_or(300)),
        };
        if let Some(s) = secs {
            let clamped = s.max(1);
            min_secs = Some(min_secs.map_or(clamped, |cur| cur.min(clamped)));
        }
    }
    min_secs.map(Duration::from_secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::{BoxFuture, CollectorError, CollectorOutput, CollectorPayload};
    use crate::config::CommandsConfig;
    use crate::inventory::{AgentInfo, CollectorState, IdentityInfo, InventorySection};
    use crate::overrides::OverrideEngine;
    use crate::sources::SourceEvaluator;
    use uuid::Uuid;

    struct FastIdentityCollector;
    impl Collector for FastIdentityCollector {
        fn section(&self) -> InventorySection {
            InventorySection::Identity
        }
        fn collect(&self) -> BoxFuture<'_, Result<CollectorOutput, CollectorError>> {
            Box::pin(async {
                Ok(CollectorOutput::ok(CollectorPayload::Identity(
                    IdentityInfo {
                        hostname: Some("fast-host".to_string()),
                        ..IdentityInfo::default()
                    },
                )))
            })
        }
    }

    struct SlowSoftwareCollector;
    impl Collector for SlowSoftwareCollector {
        fn section(&self) -> InventorySection {
            InventorySection::Software
        }
        fn collect(&self) -> BoxFuture<'_, Result<CollectorOutput, CollectorError>> {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(400)).await;
                Ok(CollectorOutput::ok(CollectorPayload::Software(vec![])))
            })
        }
    }

    #[tokio::test]
    async fn bounded_startup_returns_promptly_with_slow_collector_pending() {
        let cfg = Arc::new(Config::default());
        let engine =
            Arc::new(OverrideEngine::new(SourceEvaluator::new(CommandsConfig::default())).unwrap());
        let cache = Arc::new(InventoryCache::new(
            AgentInfo {
                version: "0.1.0".to_string(),
                id: Uuid::nil(),
            },
            Arc::clone(&cfg),
            engine,
        ));

        let collectors: Vec<Arc<dyn Collector>> = vec![
            Arc::new(FastIdentityCollector),
            Arc::new(SlowSoftwareCollector),
        ];

        let scheduler = InventoryScheduler::new(
            cfg,
            Arc::clone(&cache),
            collectors,
            SchedulerConfig {
                startup_timeout: Duration::from_millis(80),
                collector_timeout: Duration::from_secs(5),
                expensive_jitter_ratio: 0.1,
            },
        );

        let start = Instant::now();
        let handle = scheduler.start().await;
        assert!(start.elapsed() < Duration::from_millis(300));

        // Fast collector completed; slow collector is still pending
        let snap1 = cache.snapshot().await;
        assert_eq!(
            snap1.status_response.collectors[&InventorySection::Identity].state,
            CollectorState::Ok
        );
        assert_eq!(
            snap1.status_response.collectors[&InventorySection::Software].state,
            CollectorState::Pending
        );

        // Wait for slow collector to finish in the background
        tokio::time::sleep(Duration::from_millis(450)).await;
        let snap2 = cache.snapshot().await;
        assert_eq!(
            snap2.status_response.collectors[&InventorySection::Software].state,
            CollectorState::Ok
        );

        handle.shutdown().await;
    }

    #[test]
    fn jitter_bounds_expensive_collector_delay() {
        let base = Duration::from_secs(100);
        for _ in 0..50 {
            let d = compute_next_delay(base, true, 0.10);
            assert!(d >= Duration::from_secs(90) && d <= Duration::from_secs(110));
        }
        assert_eq!(compute_next_delay(base, false, 0.10), base);
    }
}
