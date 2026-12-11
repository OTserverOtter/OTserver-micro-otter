//! Read-only host security posture collector (`security`, disabled by default).

use crate::collectors::{BoxFuture, Collector, CollectorError, CollectorOutput};
use crate::inventory::InventorySection;

/// Collects read-only host security posture (Secure Boot, TPM, firewall, disk encryption,
/// endpoint security software, and passive OS update metadata). Never collects secrets or keys.
#[derive(Debug, Default, Clone, Copy)]
pub struct SecurityCollector;

impl SecurityCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Collector for SecurityCollector {
    fn section(&self) -> InventorySection {
        InventorySection::Security
    }

    fn is_expensive(&self) -> bool {
        true
    }

    fn collect(&self) -> BoxFuture<'_, Result<CollectorOutput, CollectorError>> {
        Box::pin(async {
            #[cfg(target_os = "linux")]
            {
                crate::collectors::platform::linux::collect_security().await
            }
            #[cfg(target_os = "windows")]
            {
                crate::collectors::platform::windows::collect_security().await
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                Ok(CollectorOutput::unsupported(
                    "security collector is not supported on this OS",
                ))
            }
        })
    }
}
