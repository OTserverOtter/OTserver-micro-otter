#![cfg(feature = "collect")]

use chrono::{TimeDelta, Utc};
use micro_otter::cache::InventoryCache;
use micro_otter::collectors::{CollectorOutput, CollectorPayload};
use micro_otter::config::{CommandsConfig, Config, load_or_create_agent_id};
use micro_otter::inventory::{AgentInfo, CollectorState, InventorySection, OsInfo, SoftwareRecord};
use micro_otter::overrides::OverrideEngine;
use micro_otter::sources::SourceEvaluator;
use std::sync::{Arc, Barrier};
use uuid::Uuid;

#[test]
fn concurrent_installation_id_creation_keeps_one_uuid() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("self-report-agent-id");
    let barrier = Barrier::new(4);
    let ids = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    load_or_create_agent_id(&path).unwrap()
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>()
    });
    let persisted = load_or_create_agent_id(&path).unwrap();
    assert_eq!(persisted.get_version_num(), 4);
    assert_eq!(ids, vec![persisted; 4]);
}

#[tokio::test]
async fn failed_and_unsupported_collections_keep_the_previous_payload_and_success_time() {
    let cache = InventoryCache::new(
        AgentInfo {
            version: "0.1.0".into(),
            id: Uuid::new_v4(),
        },
        Arc::new(Config::default()),
        Arc::new(OverrideEngine::new(SourceEvaluator::new(CommandsConfig::default())).unwrap()),
    );
    let section = InventorySection::Software;
    let collected = Utc::now();
    let previous = CollectorPayload::Software(vec![SoftwareRecord {
        name: "previous".into(),
        ..SoftwareRecord::default()
    }]);
    cache
        .record_collector_success(section, CollectorOutput::ok(previous), collected, 1)
        .await;
    let later = collected + TimeDelta::seconds(1);
    cache
        .record_collector_failure(section, "failed", later, 1)
        .await;
    let stale = cache.snapshot().await;
    assert_eq!(
        stale.status_response.collectors[&section].state,
        CollectorState::Stale
    );
    assert_eq!(
        stale.status_response.collectors[&section].last_success,
        Some(collected)
    );
    assert_eq!(stale.document["software"][0]["name"], "previous");

    cache
        .record_collector_success(
            section,
            CollectorOutput::unsupported("unsupported"),
            later,
            1,
        )
        .await;
    let unsupported = cache.snapshot().await;
    assert_eq!(
        unsupported.status_response.collectors[&section].state,
        CollectorState::Unsupported
    );
    assert_eq!(
        unsupported.status_response.collectors[&section].last_success,
        Some(collected)
    );
    assert_eq!(unsupported.document["software"], stale.document["software"]);

    cache
        .record_collector_success(
            section,
            CollectorOutput::ok(CollectorPayload::Os(OsInfo::default())),
            later,
            1,
        )
        .await;
    let mismatched = cache.snapshot().await;
    assert_eq!(
        mismatched.status_response.collectors[&section].state,
        CollectorState::Stale
    );
    assert_eq!(
        mismatched.status_response.collectors[&section].last_success,
        Some(collected)
    );
    assert_eq!(mismatched.document["software"], stale.document["software"]);
}
