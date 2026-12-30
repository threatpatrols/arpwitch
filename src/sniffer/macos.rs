use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use std::io;
use std::mem;
use std::os::unix::io::RawFd;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::error::{ArpWitchError, Result};
use crate::packet::{parse_ethernet_arp, ArpPacket};
use crate::sniffer::PacketSource;

// macOS <net/bpf.h> ioctl numbers (LP64 Darwin)
const BIOCGBLEN: libc::c_ulong = 0x4004_4266; // _IOR('B', 102, u32)
const BIOCSETF: libc::c_ulong = 0x8010_4267; // _IOW('B', 103, bpf_program)
const BIOCSETIF: libc::c_ulong = 0x8020_426c; // _IOW('B', 108, ifreq)
const BIOCIMMEDIATE: libc::c_ulong = 0x8004_4270; // _IOW('B', 112, u32)
const BIOCSSEESENT: libc::c_ulong = 0x8004_4277; // _IOW('B', 119, u32)

#[repr(C)]
struct BpfInsn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct BpfProgram {
    bf_len: u32,
    bf_insns: *mut BpfInsn,
}

#[repr(C)]
struct BpfTimeval32 {
    tv_sec: i32,
    tv_usec: i32,
}

#[repr(C)]
struct BpfHdr {
    bh_tstamp: BpfTimeval32,
    bh_caplen: u32,
    bh_datalen: u32,
    bh_hdrlen: u16,
}

#[repr(C)]
struct IfReq {
    ifr_name: [libc::c_char; libc::IFNAMSIZ],
    ifr_ifru: [u8; 16],
}

fn bpf_wordalign(x: usize) -> usize {
    (x + 3) & !3
}

struct BpfHandle {
    fd: RawFd,
    buf: Vec<u8>,
}

impl Drop for BpfHandle {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

pub struct MacOsArpSniffer {
    handles: Vec<BpfHandle>,
}

impl MacOsArpSniffer {
    pub fn open(interface: Option<&str>) -> Result<Self> {
        let interfaces = match interface {
            Some(iface) => vec![iface.to_string()],
            None => discover_active_interfaces()?,
        };

        if interfaces.is_empty() {
            return Err(ArpWitchError::Interface(
                "no active non-loopback network interfaces found".to_string(),
            ));
        }

        let mut handles = Vec::new();
        for iface in &interfaces {
            match open_bpf_for_interface(iface) {
                Ok(handle) => handles.push(handle),
                Err(ArpWitchError::PermissionDenied(msg)) => {
                    return Err(ArpWitchError::PermissionDenied(msg));
                }
                Err(err) => {
                    // If user explicitly asked for this interface, propagate the error.
                    if interface.is_some() {
                        return Err(err);
                    }
                    crate::logger::debug(format!(
                        "skipping interface {iface} on macOS BPF: {err}"
                    ));
                }
            }
        }

        if handles.is_empty() {
            return Err(ArpWitchError::Interface(
                "failed to attach BPF sniffer to any network interface".to_string(),
            ));
        }

        Ok(Self { handles })
    }
}

fn discover_active_interfaces() -> Result<Vec<String>> {
    let mut addrs: *mut libc::ifaddrs = ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 {
        return Err(ArpWitchError::Io(io::Error::last_os_error()));
    }

    let mut names = BTreeSet::new();
    let mut cur = addrs;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        let flags = ifa.ifa_flags as libc::c_int;
        let is_up = (flags & libc::IFF_UP) != 0;
        let is_running = (flags & libc::IFF_RUNNING) != 0;
        let is_loopback = (flags & libc::IFF_LOOPBACK) != 0;

        if is_up && is_running && !is_loopback && !ifa.ifa_name.is_null() {
            if let Ok(name) = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_str() {
                names.insert(name.to_string());
            }
        }
        cur = ifa.ifa_next;
    }

    unsafe {
        libc::freeifaddrs(addrs);
    }

    Ok(names.into_iter().collect())
}

fn open_bpf_device() -> Result<RawFd> {
    let mut saw_perm_denied = false;
    for i in 0..256 {
        let path = CString::new(format!("/dev/bpf{i}")).expect("static path");
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
        if fd >= 0 {
            return Ok(fd);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EBUSY) => continue,
            Some(libc::EACCES) | Some(libc::EPERM) => {
                saw_perm_denied = true;
                continue;
            }
            Some(libc::ENOENT) => break,
            _ => continue,
        }
    }

    if saw_perm_denied {
        Err(ArpWitchError::PermissionDenied(
            "arpwitch requires root privileges (or /dev/bpf* read access) to sniff network interfaces!"
                .to_string(),
        ))
    } else {
        Err(ArpWitchError::Other(
            "no available /dev/bpf device found".to_string(),
        ))
    }
}

fn open_bpf_for_interface(iface: &str) -> Result<BpfHandle> {
    let fd = open_bpf_device()?;

    let mut ifr: IfReq = unsafe { mem::zeroed() };
    let bytes = iface.as_bytes();
    if bytes.len() >= libc::IFNAMSIZ {
        unsafe { libc::close(fd) };
        return Err(ArpWitchError::Interface(format!(
            "interface name too long: {iface}"
        )));
    }
    for (i, &b) in bytes.iter().enumerate() {
        ifr.ifr_name[i] = b as libc::c_char;
    }

    if unsafe { libc::ioctl(fd, BIOCSETIF, &ifr) } < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(ArpWitchError::Interface(format!(
            "BIOCSETIF failed for {iface}: {err}"
        )));
    }

    let enable: u32 = 1;
    let _ = unsafe { libc::ioctl(fd, BIOCIMMEDIATE, &enable) };
    let _ = unsafe { libc::ioctl(fd, BIOCSSEESENT, &enable) };

    // Classic BPF filter: accept EtherType 0x0806 (ARP) or 0x8100 (802.1Q VLAN).
    let mut insns = [
        BpfInsn { code: 0x28, jt: 0, jf: 0, k: 12 },       // ldh [12]
        BpfInsn { code: 0x15, jt: 1, jf: 0, k: 0x0806 },   // jeq #0x0806 -> accept
        BpfInsn { code: 0x15, jt: 0, jf: 1, k: 0x8100 },   // jeq #0x8100 -> accept, else drop
        BpfInsn { code: 0x06, jt: 0, jf: 0, k: 0x0004_0000 }, // ret #262144
        BpfInsn { code: 0x06, jt: 0, jf: 0, k: 0 },        // ret #0
    ];
    let prog = BpfProgram {
        bf_len: insns.len() as u32,
        bf_insns: insns.as_mut_ptr(),
    };
    if unsafe { libc::ioctl(fd, BIOCSETF, &prog) } < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(ArpWitchError::Io(err));
    }

    let mut blen: u32 = 32768;
    if unsafe { libc::ioctl(fd, BIOCGBLEN, &mut blen) } < 0 {
        blen = 32768;
    }

    Ok(BpfHandle {
        fd,
        buf: vec![0u8; blen as usize],
    })
}

impl PacketSource for MacOsArpSniffer {
    fn sniff_batch(
        &mut self,
        max_packets: usize,
        timeout: Duration,
        stop: &AtomicBool,
    ) -> Result<Vec<ArpPacket>> {
        let mut packets = Vec::with_capacity(max_packets);
        let deadline = Instant::now() + timeout;

        while packets.len() < max_packets && !stop.load(Ordering::Relaxed) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            let wait_ms = remaining.as_millis().min(200) as libc::c_int;

            let mut pollfds: Vec<libc::pollfd> = self
                .handles
                .iter()
                .map(|h| libc::pollfd {
                    fd: h.fd,
                    events: libc::POLLIN,
                    revents: 0,
                })
                .collect();

            let ready = unsafe {
                libc::poll(
                    pollfds.as_mut_ptr(),
                    pollfds.len() as libc::nfds_t,
                    wait_ms,
                )
            };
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
                if packets.len() >= max_packets || stop.load(Ordering::Relaxed) {
                    break;
                }

                let handle = &mut self.handles[idx];
                let n = unsafe {
                    libc::read(
                        handle.fd,
                        handle.buf.as_mut_ptr().cast::<libc::c_void>(),
                        handle.buf.len(),
                    )
                };
                if n <= 0 {
                    continue;
                }

                let total = n as usize;
                let mut offset = 0usize;
                while offset + mem::size_of::<BpfHdr>() <= total {
                    let hdr = unsafe {
                        ptr::read_unaligned(handle.buf.as_ptr().add(offset).cast::<BpfHdr>())
                    };
                    let hdr_len = hdr.bh_hdrlen as usize;
                    let cap_len = hdr.bh_caplen as usize;
                    if hdr_len == 0 || offset + hdr_len + cap_len > total {
                        break;
                    }
                    let frame = &handle.buf[offset + hdr_len..offset + hdr_len + cap_len];
                    if let Some(pkt) = parse_ethernet_arp(frame) {
                        packets.push(pkt);
                        if packets.len() >= max_packets {
                            break;
                        }
                    }
                    offset += bpf_wordalign(hdr_len + cap_len);
                }
            }
        }

        Ok(packets)
    }
}
