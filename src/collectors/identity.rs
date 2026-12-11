//! Host identity and chassis metadata collector (`identity`).

use crate::collectors::{BoxFuture, Collector, CollectorError, CollectorOutput};
use crate::inventory::InventorySection;

/// Collects host identity, chassis/DMI metadata, and virtualization/hypervisor hints.
#[derive(Debug, Default, Clone, Copy)]
pub struct IdentityCollector;

impl IdentityCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Collector for IdentityCollector {
    fn section(&self) -> InventorySection {
        InventorySection::Identity
    }

    fn collect(&self) -> BoxFuture<'_, Result<CollectorOutput, CollectorError>> {
        Box::pin(async {
            #[cfg(target_os = "linux")]
            {
                crate::collectors::platform::linux::collect_identity().await
            }
            #[cfg(target_os = "windows")]
            {
                crate::collectors::platform::windows::collect_identity().await
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                Ok(CollectorOutput::unsupported(
                    "identity collector is not supported on this OS",
                ))
            }
        })
    }
}
