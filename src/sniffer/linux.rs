use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, CString};
use std::io;
use std::mem;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::error::{ArpWitchError, Result};
use crate::packet::{parse_ethernet_frame, ArpPacket, ETH_P_ARP, ETH_P_IPV6};
use crate::sniffer::{NextPacket, PacketSource};

struct LinuxSocket {
    fd: RawFd,
    bound_iface: Option<String>,
}

impl Drop for LinuxSocket {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

pub struct LinuxArpSniffer {
    sockets: Vec<LinuxSocket>,
    enable_ndp: bool,
    pending: VecDeque<ArpPacket>,
    ifname_cache: HashMap<u32, String>,
}

impl LinuxArpSniffer {
    pub fn open(interfaces: &[String], enable_ndp: bool) -> Result<Self> {
        let mut sockets = Vec::new();
        let protocols: &[u16] = if enable_ndp {
            &[ETH_P_ARP, ETH_P_IPV6]
        } else {
            &[ETH_P_ARP]
        };

        for &proto in protocols {
            if interfaces.is_empty() {
                sockets.push(open_af_packet_socket(None, proto)?);
            } else {
                for iface in interfaces {
                    sockets.push(open_af_packet_socket(Some(iface), proto)?);
                }
            }
        }

        Ok(Self {
            sockets,
            enable_ndp,
            pending: VecDeque::new(),
            ifname_cache: HashMap::new(),
        })
    }

    fn resolve_ifname(&mut self, ifindex: u32) -> Option<String> {
        if ifindex == 0 {
            return None;
        }
        if let Some(cached) = self.ifname_cache.get(&ifindex) {
            return Some(cached.clone());
        }
        let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
        let ptr = unsafe { libc::if_indextoname(ifindex, buf.as_mut_ptr()) };
        if ptr.is_null() {
            return None;
        }
        let name = unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_str()
            .ok()?
            .to_string();
        self.ifname_cache.insert(ifindex, name.clone());
        Some(name)
    }
}

fn open_af_packet_socket(interface: Option<&str>, ethertype: u16) -> Result<LinuxSocket> {
    let protocol = (ethertype as libc::c_ushort).to_be() as libc::c_int;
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
        sll.sll_protocol = (ethertype as libc::c_ushort).to_be();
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

    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
    if flags >= 0 {
        unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    }

    Ok(LinuxSocket {
        fd,
        bound_iface: interface.map(ToOwned::to_owned),
    })
}

impl PacketSource for LinuxArpSniffer {
    fn next_packet(&mut self, timeout: Duration, stop: &AtomicBool) -> Result<NextPacket> {
        if let Some(pkt) = self.pending.pop_front() {
            return Ok(NextPacket::Packet(pkt));
        }

        let mut buf = [0u8; 2048];
        let deadline = Instant::now() + timeout;

        while !stop.load(Ordering::Relaxed) {
            let now = Instant::now();
            if now >= deadline {
                return Ok(NextPacket::Timeout);
            }
            let wait_ms =
                deadline.saturating_duration_since(now).as_millis().min(200) as libc::c_int;

            let mut pollfds: Vec<libc::pollfd> = self
                .sockets
                .iter()
                .map(|s| libc::pollfd {
                    fd: s.fd,
                    events: libc::POLLIN,
                    revents: 0,
                })
                .collect();

            let ready =
                unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, wait_ms) };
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

            for (idx, pfd) in pollfds.iter().enumerate() {
                if (pfd.revents & libc::POLLIN) == 0 {
                    continue;
                }
                let fd = self.sockets[idx].fd;
                let bound_iface = self.sockets[idx].bound_iface.clone();

                loop {
                    let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
                    let mut sll_len = mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                    let n = unsafe {
                        libc::recvfrom(
                            fd,
                            buf.as_mut_ptr().cast::<libc::c_void>(),
                            buf.len(),
                            0,
                            (&mut sll as *mut libc::sockaddr_ll).cast::<libc::sockaddr>(),
                            &mut sll_len,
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
                    let iface = bound_iface
                        .clone()
                        .or_else(|| self.resolve_ifname(sll.sll_ifindex as u32));
                    if let Some(pkt) =
                        parse_ethernet_frame(&buf[..n as usize], iface, self.enable_ndp)
                    {
                        self.pending.push_back(pkt);
                    }
                }
            }

            if let Some(pkt) = self.pending.pop_front() {
                return Ok(NextPacket::Packet(pkt));
            }
        }

        Ok(NextPacket::Eof)
    }
}
