//! Native FreeBSD DHCPv4 client over `/dev/bpf` for `netavark dhcp-proxy`.
//!
//! Opens `/dev/bpf` on the host, attaches it to the container's interface
//! inside its VNET jail via an async-signal-safe forked helper, filters for
//! incoming IPv4 UDP port 68 packets in the kernel, and drives RFC 2131 DORA,
//! T1/T2 renewals, and `DHCPRELEASE` asynchronously via `AsyncFd`.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::{io, mem, net::Ipv4Addr, time::Duration};

use log::{debug, warn};
use rand::RngExt;
use tokio::io::{unix::AsyncFd, Interest};
use tokio::time::Instant;

use crate::network::core_utils::CoreUtils;
use crate::network::netns::Netns;

const IFNAMSIZ: usize = libc::IFNAMSIZ;
const BPF_ALIGNMENT: usize = mem::size_of::<libc::c_long>();

const fn bpf_ioc(inout: libc::c_ulong, num: libc::c_ulong, len: usize) -> libc::c_ulong {
    inout | ((len as libc::c_ulong & 0x1fff) << 16) | ((b'B' as libc::c_ulong) << 8) | num
}

const BIOCGBLEN: libc::c_ulong = bpf_ioc(0x4000_0000, 102, mem::size_of::<libc::c_uint>());
const BIOCSETF: libc::c_ulong = bpf_ioc(0x8000_0000, 103, mem::size_of::<bpf_program>());
const BIOCFLUSH: libc::c_ulong = bpf_ioc(0x2000_0000, 104, 0);
const BIOCSETIF: libc::c_ulong = bpf_ioc(0x8000_0000, 108, mem::size_of::<libc::ifreq>());
const BIOCIMMEDIATE: libc::c_ulong = bpf_ioc(0x8000_0000, 112, mem::size_of::<libc::c_uint>());
const BIOCSHDRCMPLT: libc::c_ulong = bpf_ioc(0x8000_0000, 117, mem::size_of::<libc::c_uint>());

const fn bpf_wordalign(x: usize) -> usize {
    (x + (BPF_ALIGNMENT - 1)) & !(BPF_ALIGNMENT - 1)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct bpf_insn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

const fn bpf_stmt(code: u16, k: u32) -> bpf_insn {
    bpf_insn {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> bpf_insn {
    bpf_insn { code, jt, jf, k }
}

#[repr(C)]
struct bpf_program {
    bf_len: libc::c_uint,
    bf_insns: *const bpf_insn,
}

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct bpf_hdr {
    bh_tstamp: libc::timeval,
    bh_caplen: u32,
    bh_datalen: u32,
    bh_hdrlen: libc::c_ushort,
}

/// Kernel `SIZEOF_BPF_HDR(struct bpf_hdr)` is 26 (`bh_hdrlen == 26` on 64-bit
/// Ethernet and `28` on 4-byte `DLT_NULL`), smaller than `sizeof(bpf_hdr) == 32`.
const BPF_HDR_MIN_LEN: usize =
    mem::offset_of!(bpf_hdr, bh_hdrlen) + mem::size_of::<libc::c_ushort>();

/// Accept only Ethernet II IPv4 unfragmented-offset UDP frames to port 68.
static DHCPV4_BPF_FILTER: [bpf_insn; 11] = [
    bpf_stmt(0x28, 12),           // ldh [12]               (EtherType)
    bpf_jump(0x15, 0x0800, 0, 8), // jeq #0x0800, +0, drop
    bpf_stmt(0x30, 23),           // ldb [23]               (IPv4 protocol)
    bpf_jump(0x15, 17, 0, 6),     // jeq #17 (UDP), +0, drop
    bpf_stmt(0x28, 20),           // ldh [20]               (IPv4 flags + frag offset)
    bpf_jump(0x45, 0x1fff, 4, 0), // jset #0x1fff, drop, +0 (allow DF 0x4000)
    bpf_stmt(0xb1, 14),           // ldxb 4*([14]&0xf)      (IPv4 IHL)
    bpf_stmt(0x48, 16),           // ldh [x + 16]           (UDP dst port)
    bpf_jump(0x15, 68, 0, 1),     // jeq #68, +0, drop
    bpf_stmt(0x06, 0xffff),       // ret #0xffff
    bpf_stmt(0x06, 0),            // drop: ret #0
];

const ETH_HDR_LEN: usize = 14;
const IPV4_MIN_HDR_LEN: usize = 20;
const UDP_HDR_LEN: usize = 8;
const DHCP_FIXED_LEN: usize = 240;
const BOOTP_MIN_LEN: usize = 300;
const ETHERTYPE_IPV4: u16 = 0x0800;
const IPPROTO_UDP_U8: u8 = 17;
const DHCP_SERVER_PORT: u16 = 67;
const DHCP_CLIENT_PORT: u16 = 68;
const BOOTREQUEST: u8 = 1;
const BOOTREPLY: u8 = 2;
const HTYPE_ETHER: u8 = 1;
const HLEN_ETHER: u8 = 6;
const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const BROADCAST_MAC: [u8; 6] = [0xff; 6];

const OPT_PAD: u8 = 0;
const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTERS: u8 = 3;
const OPT_DNS_SERVERS: u8 = 6;
const OPT_HOST_NAME: u8 = 12;
const OPT_DOMAIN_NAME: u8 = 15;
const OPT_INTERFACE_MTU: u8 = 26;
const OPT_BROADCAST_ADDR: u8 = 28;
const OPT_NTP_SERVERS: u8 = 42;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE_TIME: u8 = 51;
const OPT_OVERLOAD: u8 = 52;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_PARAM_REQ_LIST: u8 = 55;
const OPT_T1: u8 = 58;
const OPT_T2: u8 = 59;
const OPT_CLIENT_ID: u8 = 61;
const OPT_END: u8 = 255;

const DHCPDISCOVER: u8 = 1;
const DHCPOFFER: u8 = 2;
const DHCPREQUEST: u8 = 3;
const DHCPACK: u8 = 5;
const DHCPNAK: u8 = 6;
const DHCPRELEASE: u8 = 7;

const PARAM_REQUEST_LIST: [u8; 11] = [
    OPT_SUBNET_MASK,
    OPT_ROUTERS,
    OPT_DNS_SERVERS,
    OPT_HOST_NAME,
    OPT_DOMAIN_NAME,
    OPT_INTERFACE_MTU,
    OPT_BROADCAST_ADDR,
    OPT_NTP_SERVERS,
    OPT_LEASE_TIME,
    OPT_T1,
    OPT_T2,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreebsdDhcpErrorKind {
    Timeout,
    InvalidArgument,
    NoLease,
    Detached,
    Io,
}

#[derive(Debug)]
pub struct FreebsdDhcpError {
    kind: FreebsdDhcpErrorKind,
    msg: String,
}

impl FreebsdDhcpError {
    fn new(kind: FreebsdDhcpErrorKind, msg: impl Into<String>) -> Self {
        Self {
            kind,
            msg: msg.into(),
        }
    }
    fn io(msg: impl Into<String>) -> Self {
        Self::new(FreebsdDhcpErrorKind::Io, msg)
    }
    fn invalid(msg: impl Into<String>) -> Self {
        Self::new(FreebsdDhcpErrorKind::InvalidArgument, msg)
    }
    fn timeout(msg: impl Into<String>) -> Self {
        Self::new(FreebsdDhcpErrorKind::Timeout, msg)
    }
    fn no_lease(msg: impl Into<String>) -> Self {
        Self::new(FreebsdDhcpErrorKind::NoLease, msg)
    }
    fn detached(msg: impl Into<String>) -> Self {
        Self::new(FreebsdDhcpErrorKind::Detached, msg)
    }
    pub fn kind(&self) -> FreebsdDhcpErrorKind {
        self.kind
    }
}

impl std::fmt::Display for FreebsdDhcpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for FreebsdDhcpError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpV4Lease {
    pub siaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub t1_sec: u32,
    pub t2_sec: u32,
    pub lease_time_sec: u32,
    pub srv_id: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub broadcast_addr: Option<Ipv4Addr>,
    pub dns_srvs: Option<Vec<Ipv4Addr>>,
    pub gateways: Option<Vec<Ipv4Addr>>,
    pub ntp_srvs: Option<Vec<Ipv4Addr>>,
    pub mtu: Option<u16>,
    pub host_name: Option<String>,
    pub domain_name: Option<String>,
}

impl Default for DhcpV4Lease {
    fn default() -> Self {
        Self {
            siaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            t1_sec: 0,
            t2_sec: 0,
            lease_time_sec: 0,
            srv_id: Ipv4Addr::UNSPECIFIED,
            subnet_mask: Ipv4Addr::UNSPECIFIED,
            broadcast_addr: None,
            dns_srvs: None,
            gateways: None,
            ntp_srvs: None,
            mtu: None,
            host_name: None,
            domain_name: None,
        }
    }
}

#[derive(Debug, Clone)]
struct ActiveLease {
    lease: DhcpV4Lease,
    server_mac: Option<[u8; 6]>,
    obtained_at: Instant,
}

pub struct DhcpV4Client {
    bpf: AsyncFd<OwnedFd>,
    read_buf: Vec<u8>,
    ns_path: String,
    jid: libc::c_int,
    iface: String,
    mac: [u8; 6],
    host_name: Option<String>,
    timeout_sec: u32,
    ip_id: u16,
    active: Option<ActiveLease>,
}

impl std::fmt::Debug for DhcpV4Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DhcpV4Client")
            .field("fd", &self.bpf.as_raw_fd())
            .field("iface", &self.iface)
            .field("mac", &self.mac)
            .field("active", &self.active)
            .finish()
    }
}

impl DhcpV4Client {
    pub async fn new(
        ns_path: &str,
        container_iface: &str,
        container_mac_addr: &str,
        host_name: &str,
        timeout_sec: u32,
    ) -> Result<Self, FreebsdDhcpError> {
        let mac: [u8; 6] = CoreUtils::decode_address_from_hex(container_mac_addr)
            .map_err(|e| {
                FreebsdDhcpError::invalid(format!("invalid MAC {container_mac_addr:?}: {e}"))
            })?
            .try_into()
            .map_err(|_| {
                FreebsdDhcpError::invalid(format!(
                    "expected 6-byte MAC, got {container_mac_addr:?}"
                ))
            })?;

        let (ns, iface) = (ns_path.to_string(), container_iface.to_string());
        let (fd, buf_len, jid) = tokio::task::spawn_blocking(move || open_vnet_bpf(&ns, &iface))
            .await
            .map_err(|e| FreebsdDhcpError::io(format!("join bpf attach: {e}")))??;

        // SAFETY: `fd` is a freshly opened `O_NONBLOCK` `OwnedFd` exclusively owned by `AsyncFd`.
        let bpf = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }
            .map_err(|e| FreebsdDhcpError::io(format!("AsyncFd(/dev/bpf): {e}")))?;

        Ok(Self {
            bpf,
            read_buf: vec![0u8; buf_len],
            ns_path: ns_path.to_string(),
            jid,
            iface: container_iface.to_string(),
            mac,
            host_name: sanitize_dhcp_hostname(host_name),
            timeout_sec: timeout_sec.max(2),
            ip_id: rand::random(),
            active: None,
        })
    }

    pub async fn run(&mut self) -> Result<DhcpV4Lease, FreebsdDhcpError> {
        let next = match self.active.clone() {
            None => self.perform_dora().await?,
            Some(cur) => match self.perform_renewal(&cur).await {
                Ok(renewed) => renewed,
                Err(e) if e.kind() == FreebsdDhcpErrorKind::Detached => return Err(e),
                Err(e) => {
                    warn!(
                        "DHCPv4 renewal failed on {} ({e}), retrying DORA",
                        self.iface
                    );
                    self.active = None;
                    self.perform_dora().await?
                }
            },
        };
        let lease = next.lease.clone();
        self.active = Some(next);
        Ok(lease)
    }

    pub fn release(&mut self) -> Result<(), FreebsdDhcpError> {
        let Some(active) = self.active.take() else {
            return Ok(());
        };
        let (dst_mac, dst_ip) = match active.server_mac {
            Some(smac) if !active.lease.srv_id.is_unspecified() => (smac, active.lease.srv_id),
            _ => (BROADCAST_MAC, Ipv4Addr::BROADCAST),
        };
        match self.send_dhcp(
            dst_mac,
            active.lease.yiaddr,
            dst_ip,
            DHCPRELEASE,
            rand::random(),
            0,
            0,
            active.lease.yiaddr,
            None,
            Some(active.lease.srv_id),
        ) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == FreebsdDhcpErrorKind::Detached => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn clean_up(&mut self) {
        self.active = None;
    }

    async fn perform_dora(&mut self) -> Result<ActiveLease, FreebsdDhcpError> {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(u64::from(self.timeout_sec));
        let xid: u32 = rand::random();
        unsafe {
            let _ = libc::ioctl(self.bpf.get_ref().as_raw_fd(), BIOCFLUSH);
        }

        let mut attempt = 0u32;
        let offer = loop {
            if Instant::now() >= deadline {
                return Err(FreebsdDhcpError::timeout(format!(
                    "timed out waiting for DHCPOFFER on {} after {}s",
                    self.iface, self.timeout_sec
                )));
            }
            let secs = start.elapsed().as_secs().min(u64::from(u16::MAX)) as u16;
            let flags = if attempt >= 2 { 0x8000 } else { 0 };
            self.send_dhcp(
                BROADCAST_MAC,
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::BROADCAST,
                DHCPDISCOVER,
                xid,
                secs,
                flags,
                Ipv4Addr::UNSPECIFIED,
                None,
                None,
            )?;
            let wait =
                retry_backoff(attempt).min(deadline.saturating_duration_since(Instant::now()));
            attempt += 1;
            if let Some(pkt) = self
                .recv_matching(xid, Instant::now() + wait, |m| m.msg_type == DHCPOFFER)
                .await?
            {
                break pkt;
            }
        };

        let mut req_attempt = 0u32;
        loop {
            if Instant::now() >= deadline {
                return Err(FreebsdDhcpError::no_lease(format!(
                    "timed out waiting for DHCPACK for {} on {}",
                    offer.lease.yiaddr, self.iface
                )));
            }
            let req_sent = Instant::now();
            let secs = start.elapsed().as_secs().min(u64::from(u16::MAX)) as u16;
            let flags = if req_attempt >= 2 { 0x8000 } else { 0 };
            let srv_id = (!offer.lease.srv_id.is_unspecified()).then_some(offer.lease.srv_id);
            self.send_dhcp(
                BROADCAST_MAC,
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::BROADCAST,
                DHCPREQUEST,
                xid,
                secs,
                flags,
                Ipv4Addr::UNSPECIFIED,
                Some(offer.lease.yiaddr),
                srv_id,
            )?;
            let wait =
                retry_backoff(req_attempt).min(deadline.saturating_duration_since(Instant::now()));
            req_attempt += 1;
            if let Some(pkt) = self
                .recv_matching(xid, Instant::now() + wait, |m| {
                    matches!(m.msg_type, DHCPACK | DHCPNAK)
                        && (offer.lease.srv_id.is_unspecified()
                            || m.lease.srv_id.is_unspecified()
                            || m.lease.srv_id == offer.lease.srv_id)
                })
                .await?
            {
                if pkt.msg_type == DHCPNAK {
                    return Err(FreebsdDhcpError::no_lease(format!(
                        "DHCP server sent DHCPNAK on {}",
                        self.iface
                    )));
                }
                return Ok(pkt.into_active(req_sent));
            }
        }
    }

    async fn perform_renewal(
        &mut self,
        active: &ActiveLease,
    ) -> Result<ActiveLease, FreebsdDhcpError> {
        let (lease_sec, t1_sec, t2_sec) = normalize_timers(
            active.lease.lease_time_sec,
            Some(active.lease.t1_sec),
            Some(active.lease.t2_sec),
        );
        let t1_at = active.obtained_at + Duration::from_secs(u64::from(t1_sec));
        let t2_at = active.obtained_at + Duration::from_secs(u64::from(t2_sec));
        let expire_at = active.obtained_at + Duration::from_secs(u64::from(lease_sec));

        while self.wait_bpf_read(t1_at).await?.is_some() {}

        let xid: u32 = rand::random();
        let renew_start = Instant::now();

        while Instant::now() < expire_at {
            self.check_jail_alive()?;
            let req_sent = Instant::now();
            let rebinding = req_sent >= t2_at;
            let secs = renew_start.elapsed().as_secs().min(u64::from(u16::MAX)) as u16;
            let (dst_mac, dst_ip) = match (rebinding, active.server_mac) {
                (false, Some(smac)) if !active.lease.srv_id.is_unspecified() => {
                    (smac, active.lease.srv_id)
                }
                _ => (BROADCAST_MAC, Ipv4Addr::BROADCAST),
            };
            let limit = if !rebinding && t2_at > req_sent {
                t2_at
            } else {
                expire_at
            };
            let rem = limit.saturating_duration_since(req_sent);
            let wait = (rem / 2)
                .clamp(Duration::from_secs(1), Duration::from_secs(60))
                .min(rem.max(Duration::from_millis(250)));

            if let Err(err) = self.send_dhcp(
                dst_mac,
                active.lease.yiaddr,
                dst_ip,
                DHCPREQUEST,
                xid,
                secs,
                0,
                active.lease.yiaddr,
                None,
                None,
            ) {
                if err.kind() == FreebsdDhcpErrorKind::Detached {
                    return Err(err);
                }
                log::warn!(
                    "transient DHCPREQUEST write error on {} ({err}); retrying before lease expiry",
                    self.iface
                );
                tokio::time::sleep(wait).await;
                continue;
            }

            if let Some(pkt) = self
                .recv_matching(xid, Instant::now() + wait, |m| {
                    matches!(m.msg_type, DHCPACK | DHCPNAK)
                })
                .await?
            {
                if pkt.msg_type == DHCPNAK {
                    return Err(FreebsdDhcpError::no_lease(format!(
                        "DHCP server sent DHCPNAK during renewal on {}",
                        self.iface
                    )));
                }
                debug!(
                    "renewed DHCPv4 lease {} on {}",
                    pkt.lease.yiaddr, self.iface
                );
                return Ok(pkt.into_active(req_sent));
            }
        }
        self.check_jail_alive()?;

        Err(FreebsdDhcpError::timeout(format!(
            "DHCPv4 lease {} expired on {}",
            active.lease.yiaddr, self.iface
        )))
    }

    async fn wait_bpf_read(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<usize>, FreebsdDhcpError> {
        loop {
            if Instant::now() >= deadline {
                return Ok(None);
            }
            let readable = tokio::select! {
                _ = tokio::time::sleep_until(deadline) => return Ok(None),
                res = self.bpf.readable() => res,
            };
            let mut guard =
                readable.map_err(|e| FreebsdDhcpError::io(format!("bpf readable: {e}")))?;
            match guard
                .try_io(|inner| bpf_read_raw(inner.get_ref().as_raw_fd(), &mut self.read_buf))
            {
                Ok(Ok(0)) => {
                    return Err(FreebsdDhcpError::detached(format!(
                        "BPF interface {} EOF",
                        self.iface
                    )));
                }
                Ok(Ok(n)) => return Ok(Some(n)),
                Ok(Err(e)) if is_detach_errno(&e) => {
                    return Err(FreebsdDhcpError::detached(format!(
                        "interface {} detached: {e}",
                        self.iface
                    )));
                }
                Ok(Err(e)) => {
                    return Err(FreebsdDhcpError::io(format!(
                        "BPF read on {}: {e}",
                        self.iface
                    )));
                }
                Err(_would_block) => continue,
            }
        }
    }

    async fn recv_matching<F>(
        &mut self,
        expected_xid: u32,
        deadline: Instant,
        accept: F,
    ) -> Result<Option<ParsedDhcpReply>, FreebsdDhcpError>
    where
        F: Fn(&ParsedDhcpReply) -> bool,
    {
        while let Some(n) = self.wait_bpf_read(deadline).await? {
            for frame in BpfRecords::new(&self.read_buf[..n]) {
                if let Some(reply) = parse_dhcp_reply_frame(frame, expected_xid, &self.mac) {
                    if accept(&reply) {
                        return Ok(Some(reply));
                    }
                }
            }
        }
        Ok(None)
    }

    fn check_jail_alive(&self) -> Result<(), FreebsdDhcpError> {
        if self.jid >= 0 && Netns::open(&self.ns_path).map(|n| n.jid()).ok() != Some(self.jid) {
            return Err(FreebsdDhcpError::detached(format!(
                "VNET jail {} (jid {}) no longer exists",
                self.ns_path, self.jid
            )));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn send_dhcp(
        &mut self,
        dst_mac: [u8; 6],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        msg_type: u8,
        xid: u32,
        secs: u16,
        flags: u16,
        ciaddr: Ipv4Addr,
        req_ip: Option<Ipv4Addr>,
        srv_id: Option<Ipv4Addr>,
    ) -> Result<(), FreebsdDhcpError> {
        let payload = build_dhcp_packet(
            msg_type,
            xid,
            secs,
            flags,
            ciaddr,
            &self.mac,
            req_ip,
            srv_id,
            self.host_name.as_deref(),
        );
        self.ip_id = self.ip_id.wrapping_add(1);
        let frame =
            build_eth_ipv4_udp_frame(dst_mac, self.mac, src_ip, dst_ip, self.ip_id, &payload);
        let fd = self.bpf.get_ref().as_raw_fd();
        let rc = unsafe { libc::write(fd, frame.as_ptr() as *const libc::c_void, frame.len()) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if is_detach_errno(&err) {
                return Err(FreebsdDhcpError::detached(format!(
                    "interface {} detached on write: {err}",
                    self.iface
                )));
            }
            return Err(FreebsdDhcpError::io(format!(
                "BPF write on {}: {err}",
                self.iface
            )));
        }
        Ok(())
    }
}

/// Only `ENXIO` (`bd_bif == NULL`) indicates permanent BPF interface detachment;
/// `ENETDOWN` occurs transiently when an interface is toggled `IFF_DOWN`.
fn is_detach_errno(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::ENXIO)
}

fn bpf_read_raw(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    let rc = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

fn retry_backoff(attempt: u32) -> Duration {
    let base_ms: u64 = match attempt {
        0 => 1_000,
        1 => 2_000,
        _ => 4_000,
    };
    Duration::from_millis(base_ms + rand::rng().random_range(0..=250))
}

fn normalize_timers(lease: u32, t1: Option<u32>, t2: Option<u32>) -> (u32, u32, u32) {
    let lease_sec = lease.max(2);
    let t1_sec = t1
        .filter(|&v| v > 0 && v < lease_sec)
        .unwrap_or_else(|| (lease_sec / 2).max(1));
    let t2_sec = t2
        .filter(|&v| v > t1_sec && v < lease_sec)
        .unwrap_or_else(|| {
            ((u64::from(lease_sec) * 7) / 8)
                .max(u64::from(t1_sec) + 1)
                .min(u64::from(lease_sec - 1).max(u64::from(t1_sec))) as u32
        });
    (lease_sec, t1_sec, t2_sec)
}

fn bpf_ioctl<T>(
    fd: RawFd,
    req: libc::c_ulong,
    arg: *const T,
    name: &str,
) -> Result<(), FreebsdDhcpError> {
    if unsafe { libc::ioctl(fd, req, arg) } < 0 {
        Err(FreebsdDhcpError::io(format!(
            "{name}: {}",
            io::Error::last_os_error()
        )))
    } else {
        Ok(())
    }
}

fn open_vnet_bpf(
    ns_path: &str,
    container_iface: &str,
) -> Result<(OwnedFd, usize, libc::c_int), FreebsdDhcpError> {
    if container_iface.is_empty()
        || container_iface.len() >= IFNAMSIZ
        || container_iface.contains('\0')
    {
        return Err(FreebsdDhcpError::invalid(format!(
            "invalid container interface name {container_iface:?}"
        )));
    }
    let jid = Netns::open(ns_path)
        .map_err(|e| FreebsdDhcpError::invalid(format!("open VNET jail {ns_path:?}: {e}")))?
        .jid();

    let raw_bpf = unsafe {
        libc::open(
            c"/dev/bpf".as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_bpf < 0 {
        return Err(FreebsdDhcpError::io(format!(
            "open /dev/bpf: {}",
            io::Error::last_os_error()
        )));
    }
    let bpf_fd = unsafe { OwnedFd::from_raw_fd(raw_bpf) };

    let mut ifr: libc::ifreq = unsafe { mem::zeroed() };
    for (dst, src) in ifr.ifr_name.iter_mut().zip(container_iface.bytes()) {
        *dst = src as libc::c_char;
    }

    if jid < 0 {
        bpf_ioctl(bpf_fd.as_raw_fd(), BIOCSETIF, &ifr, container_iface)
            .map_err(|e| FreebsdDhcpError::invalid(e.msg))?;
    } else {
        attach_bpf_in_jail(bpf_fd.as_raw_fd(), jid, &mut ifr, container_iface)?;
    }

    let one: libc::c_uint = 1;
    bpf_ioctl(bpf_fd.as_raw_fd(), BIOCIMMEDIATE, &one, "BIOCIMMEDIATE")?;
    bpf_ioctl(bpf_fd.as_raw_fd(), BIOCSHDRCMPLT, &one, "BIOCSHDRCMPLT")?;
    let prog = bpf_program {
        bf_len: DHCPV4_BPF_FILTER.len() as libc::c_uint,
        bf_insns: DHCPV4_BPF_FILTER.as_ptr(),
    };
    bpf_ioctl(bpf_fd.as_raw_fd(), BIOCSETF, &prog, "BIOCSETF")?;
    let mut blen: libc::c_uint = 4096;
    if unsafe { libc::ioctl(bpf_fd.as_raw_fd(), BIOCGBLEN, &mut blen) } < 0 {
        return Err(FreebsdDhcpError::io(format!(
            "BIOCGBLEN: {}",
            io::Error::last_os_error()
        )));
    }
    Ok((bpf_fd, blen as usize, jid))
}

/// Fork and run ONLY async-signal-safe syscalls in the child because
/// `netavark dhcp-proxy` runs inside a multi-threaded Tokio runtime.
fn attach_bpf_in_jail(
    bpf_fd: RawFd,
    jid: libc::c_int,
    ifr: &mut libc::ifreq,
    container_iface: &str,
) -> Result<(), FreebsdDhcpError> {
    let mut pipe_fds = [-1 as RawFd; 2];
    if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(FreebsdDhcpError::io(format!(
            "pipe2: {}",
            io::Error::last_os_error()
        )));
    }
    let read_pipe = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
    let write_pipe = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(FreebsdDhcpError::io(format!(
            "fork: {}",
            io::Error::last_os_error()
        )));
    }
    if pid == 0 {
        let wfd = write_pipe.as_raw_fd();
        let _ = unsafe { libc::close(read_pipe.as_raw_fd()) };
        let step = if unsafe { libc::jail_attach(jid) } != 0 {
            1
        } else if unsafe { libc::ioctl(bpf_fd, BIOCSETIF, ifr as *mut libc::ifreq) } < 0 {
            2
        } else {
            0
        };
        if step != 0 {
            let msg: [i32; 2] = [step, unsafe { *libc::__error() }];
            let _ = unsafe {
                libc::write(
                    wfd,
                    msg.as_ptr() as *const libc::c_void,
                    mem::size_of_val(&msg),
                )
            };
            unsafe { libc::_exit(1) };
        }
        unsafe { libc::_exit(0) };
    }

    drop(write_pipe);
    let mut report = [0i32; 2];
    let n = unsafe {
        libc::read(
            read_pipe.as_raw_fd(),
            report.as_mut_ptr() as *mut libc::c_void,
            mem::size_of_val(&report),
        )
    };
    drop(read_pipe);

    let mut status: libc::c_int = 0;
    while unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(FreebsdDhcpError::io(format!("waitpid({pid}): {err}")));
        }
    }
    if n == mem::size_of_val(&report) as isize {
        let os_err = io::Error::from_raw_os_error(report[1]);
        let op = if report[0] == 1 {
            format!("jail_attach({jid})")
        } else {
            format!("BIOCSETIF({container_iface})")
        };
        return Err(FreebsdDhcpError::invalid(format!("{op}: {os_err}")));
    }
    if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        return Err(FreebsdDhcpError::io(format!(
            "BPF attach helper exited abnormally (status=0x{status:x})"
        )));
    }
    Ok(())
}

fn sanitize_dhcp_hostname(raw: &str) -> Option<String> {
    let label = raw.split('.').next().unwrap_or("");
    let cleaned: String = label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(63)
        .collect();
    let trimmed = cleaned.trim_matches('-');
    (!trimmed.is_empty()).then(|| trimmed.to_ascii_lowercase())
}

struct BpfRecords<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> BpfRecords<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, offset: 0 }
    }
}

impl<'a> Iterator for BpfRecords<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset.checked_add(BPF_HDR_MIN_LEN)? > self.buf.len() {
            return None;
        }
        let rec = &self.buf[self.offset..];
        let cap_off = mem::offset_of!(bpf_hdr, bh_caplen);
        let hdr_off = mem::offset_of!(bpf_hdr, bh_hdrlen);
        let cap_len = u32::from_ne_bytes(rec[cap_off..cap_off + 4].try_into().ok()?) as usize;
        let hdr_len = u16::from_ne_bytes(rec[hdr_off..hdr_off + 2].try_into().ok()?) as usize;
        let pkt_start = self.offset.checked_add(hdr_len)?;
        let pkt_end = pkt_start.checked_add(cap_len)?;
        if hdr_len < BPF_HDR_MIN_LEN || pkt_end > self.buf.len() {
            return None;
        }
        let step = bpf_wordalign(hdr_len.saturating_add(cap_len));
        if step == 0 {
            return None;
        }
        self.offset = self.offset.saturating_add(step);
        Some(&self.buf[pkt_start..pkt_end])
    }
}

#[allow(clippy::too_many_arguments)]
fn build_dhcp_packet(
    msg_type: u8,
    xid: u32,
    secs: u16,
    flags: u16,
    ciaddr: Ipv4Addr,
    mac: &[u8; 6],
    requested_ip: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
    host_name: Option<&str>,
) -> Vec<u8> {
    let mut pkt = vec![0u8; DHCP_FIXED_LEN];
    pkt[0] = BOOTREQUEST;
    pkt[1] = HTYPE_ETHER;
    pkt[2] = HLEN_ETHER;
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    pkt[8..10].copy_from_slice(&secs.to_be_bytes());
    pkt[10..12].copy_from_slice(&flags.to_be_bytes());
    pkt[12..16].copy_from_slice(&ciaddr.octets());
    pkt[28..34].copy_from_slice(mac);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    pkt.extend_from_slice(&[OPT_MSG_TYPE, 1, msg_type, OPT_CLIENT_ID, 7, HTYPE_ETHER]);
    pkt.extend_from_slice(mac);
    if let Some(ip) = requested_ip {
        pkt.extend_from_slice(&[OPT_REQUESTED_IP, 4]);
        pkt.extend_from_slice(&ip.octets());
    }
    if let Some(srv) = server_id.filter(|s| !s.is_unspecified()) {
        pkt.extend_from_slice(&[OPT_SERVER_ID, 4]);
        pkt.extend_from_slice(&srv.octets());
    }
    if msg_type != DHCPRELEASE {
        if let Some(bytes) = host_name
            .map(str::as_bytes)
            .filter(|b| !b.is_empty() && b.len() <= 63)
        {
            pkt.extend_from_slice(&[OPT_HOST_NAME, bytes.len() as u8]);
            pkt.extend_from_slice(bytes);
        }
        pkt.extend_from_slice(&[OPT_PARAM_REQ_LIST, PARAM_REQUEST_LIST.len() as u8]);
        pkt.extend_from_slice(&PARAM_REQUEST_LIST);
    }
    pkt.push(OPT_END);
    if pkt.len() < BOOTP_MIN_LEN {
        pkt.resize(BOOTP_MIN_LEN, OPT_PAD);
    }
    pkt
}

fn build_eth_ipv4_udp_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    ip_id: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (UDP_HDR_LEN + payload.len()) as u16;
    let ip_total_len = (IPV4_MIN_HDR_LEN + UDP_HDR_LEN + payload.len()) as u16;
    let mut frame = Vec::with_capacity(ETH_HDR_LEN + ip_total_len as usize);

    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

    let ip_start = frame.len();
    frame.extend_from_slice(&[0x45, 0x10]);
    frame.extend_from_slice(&ip_total_len.to_be_bytes());
    frame.extend_from_slice(&ip_id.to_be_bytes());
    frame.extend_from_slice(&[0, 0, 64, IPPROTO_UDP_U8, 0, 0]);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    let ip_csum = !(ones_complement_sum(0, &frame[ip_start..ip_start + IPV4_MIN_HDR_LEN]) as u16);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&ip_csum.to_be_bytes());

    let udp_start = frame.len();
    frame.extend_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
    frame.extend_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(payload);
    let udp_csum = udp_ipv4_checksum(src_ip, dst_ip, &frame[udp_start..]);
    frame[udp_start + 6..udp_start + 8].copy_from_slice(&udp_csum.to_be_bytes());
    frame
}

fn ones_complement_sum(mut acc: u32, data: &[u8]) -> u32 {
    let (pairs, rem) = data.as_chunks::<2>();
    for pair in pairs {
        acc += u32::from(u16::from_be_bytes(*pair));
    }
    if let [last] = rem {
        acc += u32::from(u16::from_be_bytes([*last, 0]));
    }
    while (acc >> 16) != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc
}

fn udp_ipv4_checksum(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src_ip.octets());
    pseudo[4..8].copy_from_slice(&dst_ip.octets());
    pseudo[9] = IPPROTO_UDP_U8;
    pseudo[10..12].copy_from_slice(&(udp_segment.len() as u16).to_be_bytes());
    let sum = !(ones_complement_sum(ones_complement_sum(0, &pseudo), udp_segment) as u16);
    if sum == 0 {
        0xffff
    } else {
        sum
    }
}

#[derive(Debug, Clone)]
struct ParsedDhcpReply {
    msg_type: u8,
    server_mac: Option<[u8; 6]>,
    lease: DhcpV4Lease,
}

impl ParsedDhcpReply {
    fn into_active(self, obtained_at: Instant) -> ActiveLease {
        ActiveLease {
            lease: self.lease,
            server_mac: self.server_mac,
            obtained_at,
        }
    }
}

#[derive(Default)]
struct RawDhcpOpts {
    msg_type: Option<u8>,
    srv_id: Option<Ipv4Addr>,
    subnet_mask: Option<Ipv4Addr>,
    broadcast_addr: Option<Ipv4Addr>,
    routers: Vec<Ipv4Addr>,
    dns_srvs: Vec<Ipv4Addr>,
    ntp_srvs: Vec<Ipv4Addr>,
    mtu: Option<u16>,
    host_name: Option<String>,
    domain_name: Option<String>,
    lease_time: Option<u32>,
    t1: Option<u32>,
    t2: Option<u32>,
    overload: u8,
}

fn parse_dhcp_reply_frame(
    frame: &[u8],
    expected_xid: u32,
    expected_mac: &[u8; 6],
) -> Option<ParsedDhcpReply> {
    if frame.len() < ETH_HDR_LEN + IPV4_MIN_HDR_LEN + UDP_HDR_LEN + DHCP_FIXED_LEN
        || u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_IPV4
    {
        return None;
    }
    let src_mac: [u8; 6] = frame[6..12].try_into().ok()?;
    let server_mac = (src_mac != [0; 6] && (src_mac[0] & 1) == 0).then_some(src_mac);

    let ip = &frame[ETH_HDR_LEN..];
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    let ip_total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if (ip[0] >> 4) != 4
        || ihl < IPV4_MIN_HDR_LEN
        || ip_total_len < ihl + UDP_HDR_LEN + DHCP_FIXED_LEN
        || ip.len() < ip_total_len
        || (u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff) != 0
        || ip[9] != IPPROTO_UDP_U8
    {
        return None;
    }
    let ip_src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);

    let udp = &ip[ihl..ip_total_len];
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if u16::from_be_bytes([udp[2], udp[3]]) != DHCP_CLIENT_PORT
        || udp_len < UDP_HDR_LEN + DHCP_FIXED_LEN
        || udp.len() < udp_len
    {
        return None;
    }

    let dhcp = &udp[UDP_HDR_LEN..udp_len];
    if dhcp[0] != BOOTREPLY
        || dhcp[1] != HTYPE_ETHER
        || dhcp[2] != HLEN_ETHER
        || u32::from_be_bytes([dhcp[4], dhcp[5], dhcp[6], dhcp[7]]) != expected_xid
        || &dhcp[28..34] != expected_mac
        || dhcp[236..240] != DHCP_MAGIC_COOKIE
    {
        return None;
    }

    let yiaddr = Ipv4Addr::new(dhcp[16], dhcp[17], dhcp[18], dhcp[19]);
    let siaddr = Ipv4Addr::new(dhcp[20], dhcp[21], dhcp[22], dhcp[23]);

    let mut raw = RawDhcpOpts::default();
    parse_dhcp_options(&dhcp[DHCP_FIXED_LEN..], &mut raw, true);
    if (raw.overload & 1) != 0 {
        parse_dhcp_options(&dhcp[108..236], &mut raw, false);
    }
    if (raw.overload & 2) != 0 {
        parse_dhcp_options(&dhcp[44..108], &mut raw, false);
    }

    let msg_type = raw.msg_type?;
    if matches!(msg_type, DHCPOFFER | DHCPACK) && yiaddr.is_unspecified() {
        return None;
    }
    let (lease_time_sec, t1_sec, t2_sec) =
        normalize_timers(raw.lease_time.unwrap_or(3600), raw.t1, raw.t2);
    let srv_id = raw.srv_id.unwrap_or(if !siaddr.is_unspecified() {
        siaddr
    } else {
        ip_src
    });
    let subnet_mask = raw
        .subnet_mask
        .unwrap_or_else(|| default_classful_mask(yiaddr));

    Some(ParsedDhcpReply {
        msg_type,
        server_mac,
        lease: DhcpV4Lease {
            siaddr,
            yiaddr,
            t1_sec,
            t2_sec,
            lease_time_sec,
            srv_id,
            subnet_mask,
            broadcast_addr: raw.broadcast_addr,
            dns_srvs: (!raw.dns_srvs.is_empty()).then_some(raw.dns_srvs),
            gateways: (!raw.routers.is_empty()).then_some(raw.routers),
            ntp_srvs: (!raw.ntp_srvs.is_empty()).then_some(raw.ntp_srvs),
            mtu: raw.mtu,
            host_name: raw.host_name,
            domain_name: raw.domain_name,
        },
    })
}

fn parse_dhcp_options(opts: &[u8], out: &mut RawDhcpOpts, allow_overload: bool) {
    let mut i = 0;
    while i < opts.len() {
        let code = opts[i];
        i += 1;
        if code == OPT_PAD {
            continue;
        }
        if code == OPT_END || i >= opts.len() {
            break;
        }
        let len = opts[i] as usize;
        i += 1;
        if i + len > opts.len() {
            break;
        }
        let val = &opts[i..i + len];
        i += len;

        match code {
            OPT_MSG_TYPE if len == 1 => out.msg_type = Some(val[0]),
            OPT_SERVER_ID if len == 4 => out.srv_id = ipv4_from(val),
            OPT_SUBNET_MASK if len == 4 => out.subnet_mask = ipv4_from(val),
            OPT_BROADCAST_ADDR if len == 4 => out.broadcast_addr = ipv4_from(val),
            OPT_ROUTERS => push_ipv4_list(val, &mut out.routers),
            OPT_DNS_SERVERS => push_ipv4_list(val, &mut out.dns_srvs),
            OPT_NTP_SERVERS => push_ipv4_list(val, &mut out.ntp_srvs),
            OPT_INTERFACE_MTU if len == 2 => {
                let m = u16::from_be_bytes([val[0], val[1]]);
                if m >= 68 {
                    out.mtu = Some(m);
                }
            }
            OPT_HOST_NAME => out.host_name = opt_str(val).or(out.host_name.take()),
            OPT_DOMAIN_NAME => out.domain_name = opt_str(val).or(out.domain_name.take()),
            OPT_LEASE_TIME if len == 4 => out.lease_time = u32_from(val),
            OPT_T1 if len == 4 => out.t1 = u32_from(val),
            OPT_T2 if len == 4 => out.t2 = u32_from(val),
            OPT_OVERLOAD if len == 1 && allow_overload => out.overload = val[0],
            _ => {}
        }
    }
}

fn ipv4_from(val: &[u8]) -> Option<Ipv4Addr> {
    <[u8; 4]>::try_from(val).ok().map(Ipv4Addr::from)
}

fn u32_from(val: &[u8]) -> Option<u32> {
    <[u8; 4]>::try_from(val).ok().map(u32::from_be_bytes)
}

fn push_ipv4_list(val: &[u8], dst: &mut Vec<Ipv4Addr>) {
    if val.len() >= 4 && val.len().is_multiple_of(4) {
        dst.extend(val.as_chunks::<4>().0.iter().copied().map(Ipv4Addr::from));
    }
}

fn opt_str(val: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(val).ok()?.trim_end_matches('\0').trim();
    // Allow only `[A-Za-z0-9._-]` (rejecting control characters and whitespace)
    // so hostile DHCP options cannot inject lines or directives into `/etc/resolv.conf`.
    let valid = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    valid.then(|| s.to_string())
}

fn default_classful_mask(ip: Ipv4Addr) -> Ipv4Addr {
    match ip.octets()[0] {
        0..=127 => Ipv4Addr::new(255, 0, 0, 0),
        128..=191 => Ipv4Addr::new(255, 255, 0, 0),
        _ => Ipv4Addr::new(255, 255, 255, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bpf_abi_matches_freebsd_headers() {
        assert_eq!(mem::size_of::<bpf_insn>(), 8);
        if cfg!(target_pointer_width = "64") {
            assert_eq!(mem::size_of::<bpf_program>(), 16);
            assert_eq!(mem::size_of::<bpf_hdr>(), 32);
            assert_eq!(BPF_HDR_MIN_LEN, 26);
            assert_eq!(BIOCGBLEN, 0x4004_4266);
            assert_eq!(BIOCSETF, 0x8010_4267);
            assert_eq!(BIOCFLUSH, 0x2000_4268);
            assert_eq!(BIOCSETIF, 0x8020_426c);
            assert_eq!(BIOCIMMEDIATE, 0x8004_4270);
            assert_eq!(BIOCSHDRCMPLT, 0x8004_4275);
            assert_eq!(bpf_wordalign(33), 40);
            assert_eq!(bpf_wordalign(32), 32);
        }
    }

    #[test]
    fn hostname_sanitization_follows_rfc1123() {
        assert_eq!(
            sanitize_dhcp_hostname("My_Container-01.podman.local"),
            Some("mycontainer-01".to_string())
        );
        assert_eq!(sanitize_dhcp_hostname("---"), None);
        assert_eq!(sanitize_dhcp_hostname(""), None);
        assert_eq!(sanitize_dhcp_hostname(&"a".repeat(80)).unwrap().len(), 63);
    }

    #[test]
    fn dhcp_discover_encodes_mac_client_id_and_pads_to_bootp_min() {
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let pkt = build_dhcp_packet(
            DHCPDISCOVER,
            0xdead_beef,
            3,
            0,
            Ipv4Addr::UNSPECIFIED,
            &mac,
            None,
            None,
            Some("web-1"),
        );
        assert_eq!(pkt.len(), BOOTP_MIN_LEN);
        assert_eq!(pkt[0], BOOTREQUEST);
        assert_eq!(&pkt[4..8], &0xdead_beefu32.to_be_bytes());
        assert_eq!(&pkt[28..34], &mac);
        assert_eq!(&pkt[236..240], &DHCP_MAGIC_COOKIE);
        assert_eq!(
            &pkt[240..246],
            &[OPT_MSG_TYPE, 1, DHCPDISCOVER, OPT_CLIENT_ID, 7, 1]
        );
        assert_eq!(&pkt[246..252], &mac);
    }

    #[test]
    fn checksums_ip_options_overload_and_bpf_multi_record_roundtrip() {
        let client_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let srv_mac = [0x00, 0x16, 0x3e, 0x01, 0x02, 0x03];
        let srv_ip = Ipv4Addr::new(192, 168, 86, 1);
        let yiaddr = Ipv4Addr::new(192, 168, 86, 150);
        let xid = 0x1234_5678u32;

        let mut dhcp = vec![0u8; DHCP_FIXED_LEN];
        dhcp[0] = BOOTREPLY;
        dhcp[1] = HTYPE_ETHER;
        dhcp[2] = HLEN_ETHER;
        dhcp[4..8].copy_from_slice(&xid.to_be_bytes());
        dhcp[16..20].copy_from_slice(&yiaddr.octets());
        dhcp[20..24].copy_from_slice(&srv_ip.octets());
        dhcp[28..34].copy_from_slice(&client_mac);
        // Overload `file` (108..236) with domain_name ("lan") to verify Option 52.
        dhcp[108..114].copy_from_slice(&[OPT_DOMAIN_NAME, 3, b'l', b'a', b'n', OPT_END]);
        dhcp[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        dhcp.extend_from_slice(&[
            OPT_MSG_TYPE,
            1,
            DHCPACK,
            OPT_OVERLOAD,
            1,
            1,
            OPT_SERVER_ID,
            4,
            192,
            168,
            86,
            1,
            OPT_SUBNET_MASK,
            4,
            255,
            255,
            255,
            0,
            OPT_ROUTERS,
            4,
            192,
            168,
            86,
            1,
            OPT_DNS_SERVERS,
            8,
            192,
            168,
            86,
            1,
            1,
            1,
            1,
            1,
            OPT_LEASE_TIME,
            4,
            0,
            0,
            0,
            120,
            OPT_T1,
            4,
            0,
            0,
            0,
            50,
            OPT_T2,
            4,
            0,
            0,
            0,
            100,
            OPT_END,
        ]);

        let mut frame = build_eth_ipv4_udp_frame(client_mac, srv_mac, srv_ip, yiaddr, 7, &dhcp);
        assert_eq!(
            ones_complement_sum(0, &frame[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_MIN_HDR_LEN]) as u16,
            0xffff
        );
        let udp_off = ETH_HDR_LEN + IPV4_MIN_HDR_LEN;
        frame[udp_off..udp_off + 2].copy_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
        frame[udp_off + 2..udp_off + 4].copy_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
        frame[udp_off + 6..udp_off + 8].copy_from_slice(&[0, 0]);
        let csum = udp_ipv4_checksum(srv_ip, yiaddr, &frame[udp_off..]);
        frame[udp_off + 6..udp_off + 8].copy_from_slice(&csum.to_be_bytes());

        let mut wrong_xid = frame.clone();
        wrong_xid[udp_off + UDP_HDR_LEN + 4] ^= 0xff;

        let mut bpf_buf = Vec::new();
        for (idx, (pkt, kernel_hdrlen)) in [(&wrong_xid, 26u16), (&frame, 28u16)].iter().enumerate()
        {
            let hdr = bpf_hdr {
                bh_tstamp: libc::timeval {
                    tv_sec: 0,
                    tv_usec: 0,
                },
                bh_caplen: pkt.len() as u32,
                bh_datalen: pkt.len() as u32,
                bh_hdrlen: *kernel_hdrlen,
            };
            let hdr_bytes = unsafe {
                std::slice::from_raw_parts(&hdr as *const bpf_hdr as *const u8, BPF_HDR_MIN_LEN)
            };
            let rec_start = bpf_buf.len();
            bpf_buf.extend_from_slice(hdr_bytes);
            bpf_buf.resize(rec_start + *kernel_hdrlen as usize, 0);
            bpf_buf.extend_from_slice(pkt);
            if idx == 0 {
                let aligned = bpf_wordalign(bpf_buf.len() - rec_start);
                bpf_buf.resize(rec_start + aligned, 0);
            }
        }

        let records: Vec<&[u8]> = BpfRecords::new(&bpf_buf).collect();
        assert_eq!(records.len(), 2);
        assert!(parse_dhcp_reply_frame(records[0], xid, &client_mac).is_none());

        let parsed = parse_dhcp_reply_frame(records[1], xid, &client_mac).expect("valid DHCPACK");
        assert_eq!(parsed.msg_type, DHCPACK);
        assert_eq!(parsed.server_mac, Some(srv_mac));
        assert_eq!(parsed.lease.yiaddr, yiaddr);
        assert_eq!(parsed.lease.srv_id, srv_ip);
        assert_eq!(parsed.lease.subnet_mask, Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(parsed.lease.gateways, Some(vec![srv_ip]));
        assert_eq!(
            parsed.lease.dns_srvs,
            Some(vec![srv_ip, Ipv4Addr::new(1, 1, 1, 1)])
        );
        assert_eq!(parsed.lease.domain_name.as_deref(), Some("lan"));
        assert_eq!(parsed.lease.lease_time_sec, 120);
        assert_eq!(parsed.lease.t1_sec, 50);
        assert_eq!(parsed.lease.t2_sec, 100);

        assert_eq!(opt_str(b"example.lan\0"), Some("example.lan".to_string()));
        assert_eq!(opt_str(b"lan\nnameserver 1.2.3.4"), None);
        assert_eq!(opt_str(b"lan;evil"), None);
    }
}
