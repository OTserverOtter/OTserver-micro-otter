//! Hardware specification collector (`hardware`).

use crate::collectors::{BoxFuture, Collector, CollectorError, CollectorOutput};
use crate::inventory::InventorySection;

/// Collects CPU, memory, motherboard, BIOS/UEFI, storage, graphics, and TPM metadata.
#[derive(Debug, Default, Clone, Copy)]
pub struct HardwareCollector;

impl HardwareCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Collector for HardwareCollector {
    fn section(&self) -> InventorySection {
        InventorySection::Hardware
    }

    fn collect(&self) -> BoxFuture<'_, Result<CollectorOutput, CollectorError>> {
        Box::pin(async {
            #[cfg(target_os = "linux")]
            {
                crate::collectors::platform::linux::collect_hardware().await
            }
            #[cfg(target_os = "windows")]
            {
                crate::collectors::platform::windows::collect_hardware().await
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                Ok(CollectorOutput::unsupported(
                    "hardware collector is not supported on this OS",
                ))
            }
        })
    }
}
