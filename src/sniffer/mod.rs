use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::error::Result;
use crate::packet::ArpPacket;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextPacket {
    Packet(ArpPacket),
    Timeout,
    Eof,
}

/// Continuous, event-driven ARP/NDP packet source.
pub trait PacketSource {
    fn next_packet(&mut self, timeout: Duration, stop: &AtomicBool) -> Result<NextPacket>;
}

/// Open the native platform sniffer (`AF_PACKET` on Linux, `/dev/bpf*` on macOS).
/// When `interfaces` is empty, listens on all active network interfaces.
/// When `enable_ndp` is true, also captures IPv6 ICMPv6 Neighbor Discovery (NS/NA).
pub fn open_native_sniffer(
    interfaces: &[String],
    enable_ndp: bool,
) -> Result<Box<dyn PacketSource + Send>> {
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(linux::LinuxArpSniffer::open(
            interfaces, enable_ndp,
        )?))
    }

    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(macos::MacOsArpSniffer::open(
            interfaces, enable_ndp,
        )?))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (interfaces, enable_ndp);
        Err(crate::error::ArpWitchError::Other(
            "ARP/NDP sniffing is only supported on Linux and macOS".to_string(),
        ))
    }
}
