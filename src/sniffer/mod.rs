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

/// Continuous, event-driven ARP packet source (replaces Scapy's blocking batch model).
pub trait PacketSource {
    fn next_packet(&mut self, timeout: Duration, stop: &AtomicBool) -> Result<NextPacket>;
}

/// Open the native platform ARP sniffer (`AF_PACKET` on Linux, `/dev/bpf*` on macOS).
/// When `interfaces` is empty, listens on all active network interfaces.
pub fn open_native_sniffer(interfaces: &[String]) -> Result<Box<dyn PacketSource>> {
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(linux::LinuxArpSniffer::open(interfaces)?))
    }

    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(macos::MacOsArpSniffer::open(interfaces)?))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = interfaces;
        Err(crate::error::ArpWitchError::Other(
            "ARP sniffing is only supported on Linux and macOS".to_string(),
        ))
    }
}
