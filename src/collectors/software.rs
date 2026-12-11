//! Installed software inventory collector (`software`).

use crate::collectors::{BoxFuture, Collector, CollectorError, CollectorOutput};
use crate::inventory::InventorySection;

/// Collects installed software packages from local package databases / registry hives.
///
/// Never refreshes repositories, never hits the network, and never queries WMI `Win32_Product`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SoftwareCollector;

impl SoftwareCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Collector for SoftwareCollector {
    fn section(&self) -> InventorySection {
        InventorySection::Software
    }

    fn is_expensive(&self) -> bool {
        true
    }

    fn collect(&self) -> BoxFuture<'_, Result<CollectorOutput, CollectorError>> {
        Box::pin(async {
            #[cfg(target_os = "linux")]
            {
                crate::collectors::platform::linux::collect_software().await
            }
            #[cfg(target_os = "windows")]
            {
                crate::collectors::platform::windows::collect_software().await
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                Ok(CollectorOutput::unsupported(
                    "software collector is not supported on this OS",
                ))
            }
        })
    }
}
