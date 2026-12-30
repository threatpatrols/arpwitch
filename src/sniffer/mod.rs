use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::error::Result;
use crate::packet::ArpPacket;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

pub const DEFAULT_SNIFF_BATCH_SIZE: usize = 16;
pub const DEFAULT_SNIFF_BATCH_TIMEOUT: Duration = Duration::from_secs(2);

/// Abstraction over platform-specific ARP packet capture (enables deterministic testing).
pub trait PacketSource {
    fn sniff_batch(
        &mut self,
        max_packets: usize,
        timeout: Duration,
        stop: &AtomicBool,
    ) -> Result<Vec<ArpPacket>>;
}

/// Open the native platform ARP sniffer (`AF_PACKET` on Linux, `/dev/bpf*` on macOS).
pub fn open_native_sniffer(interface: Option<&str>) -> Result<Box<dyn PacketSource>> {
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(linux::LinuxArpSniffer::open(interface)?))
    }

    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(macos::MacOsArpSniffer::open(interface)?))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = interface;
        Err(crate::error::ArpWitchError::Other(
            "ARP sniffing is only supported on Linux and macOS".to_string(),
        ))
    }
}
