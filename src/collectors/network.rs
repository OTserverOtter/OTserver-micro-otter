//! Network interface, gateway, and DNS resolver collector (`network`).

use crate::collectors::{BoxFuture, Collector, CollectorError, CollectorOutput};
use crate::inventory::InventorySection;

/// Collects network interfaces, CIDR addresses, default gateways, and DNS resolvers.
#[derive(Debug, Default, Clone, Copy)]
pub struct NetworkCollector;

impl NetworkCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Collector for NetworkCollector {
    fn section(&self) -> InventorySection {
        InventorySection::Network
    }

    fn collect(&self) -> BoxFuture<'_, Result<CollectorOutput, CollectorError>> {
        Box::pin(async {
            #[cfg(target_os = "linux")]
            {
                crate::collectors::platform::linux::collect_network().await
            }
            #[cfg(target_os = "windows")]
            {
                crate::collectors::platform::windows::collect_network().await
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                Ok(CollectorOutput::unsupported(
                    "network collector is not supported on this OS",
                ))
            }
        })
    }
}
