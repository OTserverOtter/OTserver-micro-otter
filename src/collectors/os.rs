//! Operating system metadata collector (`os`).

use crate::collectors::{BoxFuture, Collector, CollectorError, CollectorOutput};
use crate::inventory::InventorySection;

/// Collects OS family, distribution, version/build/revision, kernel, architecture,
/// and UTC lifecycle timestamps.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsCollector;

impl OsCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Collector for OsCollector {
    fn section(&self) -> InventorySection {
        InventorySection::Os
    }

    fn collect(&self) -> BoxFuture<'_, Result<CollectorOutput, CollectorError>> {
        Box::pin(async {
            #[cfg(target_os = "linux")]
            {
                crate::collectors::platform::linux::collect_os().await
            }
            #[cfg(target_os = "windows")]
            {
                crate::collectors::platform::windows::collect_os().await
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                Ok(CollectorOutput::unsupported(
                    "os collector is not supported on this OS",
                ))
            }
        })
    }
}
