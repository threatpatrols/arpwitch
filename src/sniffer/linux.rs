use std::ffi::CString;
use std::io;
use std::mem;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::error::{ArpWitchError, Result};
use crate::packet::{parse_ethernet_arp, ArpPacket, ETH_P_ARP};
use crate::sniffer::PacketSource;

pub struct LinuxArpSniffer {
    fd: RawFd,
}

impl LinuxArpSniffer {
    pub fn open(interface: Option<&str>) -> Result<Self> {
        let protocol = (ETH_P_ARP as libc::c_ushort).to_be() as libc::c_int;
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, protocol) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::PermissionDenied
                || err.raw_os_error() == Some(libc::EPERM)
                || err.raw_os_error() == Some(libc::EACCES)
            {
                return Err(ArpWitchError::PermissionDenied(
                    "arpwitch requires root privileges or CAP_NET_RAW to sniff network interfaces!"
                        .to_string(),
                ));
            }
            return Err(ArpWitchError::Io(err));
        }

        // Bind to a specific interface if requested; otherwise AF_PACKET receives from all interfaces.
        if let Some(iface) = interface {
            let c_iface = CString::new(iface).map_err(|_| {
                unsafe { libc::close(fd) };
                ArpWitchError::Interface(format!("invalid interface name: {iface}"))
            })?;
            let ifindex = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
            if ifindex == 0 {
                unsafe { libc::close(fd) };
                return Err(ArpWitchError::Interface(format!(
                    "network interface not found: {iface}"
                )));
            }

            let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
            sll.sll_family = libc::AF_PACKET as libc::c_ushort;
            sll.sll_protocol = (ETH_P_ARP as libc::c_ushort).to_be();
            sll.sll_ifindex = ifindex as libc::c_int;

            let rc = unsafe {
                libc::bind(
                    fd,
                    (&sll as *const libc::sockaddr_ll).cast::<libc::sockaddr>(),
                    mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(ArpWitchError::Io(err));
            }
        }

        // Set non-blocking so poll() + recv() never hangs across signals.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
        if flags >= 0 {
            unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        }

        Ok(Self { fd })
    }
}

impl Drop for LinuxArpSniffer {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

impl PacketSource for LinuxArpSniffer {
    fn sniff_batch(
        &mut self,
        max_packets: usize,
        timeout: Duration,
        stop: &AtomicBool,
    ) -> Result<Vec<ArpPacket>> {
        let mut packets = Vec::with_capacity(max_packets);
        let mut buf = [0u8; 2048];
        let deadline = Instant::now() + timeout;

        while packets.len() < max_packets && !stop.load(Ordering::Relaxed) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            let wait_ms = remaining.as_millis().min(200) as libc::c_int;

            let mut pfd = libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            };

            let ready = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
            if ready < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(ArpWitchError::Io(err));
            }
            if ready == 0 {
                continue;
            }

            loop {
                if packets.len() >= max_packets || stop.load(Ordering::Relaxed) {
                    break;
                }
                let n = unsafe {
                    libc::recv(
                        self.fd,
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                        0,
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock {
                        break;
                    }
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(ArpWitchError::Io(err));
                }
                if n == 0 {
                    break;
                }
                if let Some(pkt) = parse_ethernet_arp(&buf[..n as usize]) {
                    packets.push(pkt);
                }
            }
        }

        Ok(packets)
    }
}
