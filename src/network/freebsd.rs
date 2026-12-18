//! Interface ioctls for FreeBSD.
//!
//! FreeBSD's netlink creates a cloned interface only under its cloner name
//! (`bridge0`, `epair0a`), cannot rename one, cannot move one into a jail
//! and does not manage bridge members. Those four operations are ioctls,
//! the same ones ifconfig(8) uses. Everything else (addresses, routes,
//! flags, MTU, MAC, dumps) stays on netlink.

use std::ffi::{CStr, CString};
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const IFNAMSIZ: usize = libc::IFNAMSIZ;

// <sys/ioccom.h>
const IOC_IN: libc::c_ulong = 0x8000_0000;
const IOC_OUT: libc::c_ulong = 0x4000_0000;
const IOCPARM_MASK: libc::c_ulong = 0x1fff;

const fn ioc(inout: libc::c_ulong, num: libc::c_ulong, len: usize) -> libc::c_ulong {
    inout | ((len as libc::c_ulong & IOCPARM_MASK) << 16) | ((b'i' as libc::c_ulong) << 8) | num
}

// <sys/sockio.h>
const SIOCSIFNAME: libc::c_ulong = ioc(IOC_IN, 40, mem::size_of::<libc::ifreq>());
const SIOCSIFDESCR: libc::c_ulong = ioc(IOC_IN, 41, mem::size_of::<libc::ifreq>());
const SIOCGIFDESCR: libc::c_ulong = ioc(IOC_IN | IOC_OUT, 42, mem::size_of::<libc::ifreq>());
const SIOCSIFINFO_FLAGS: libc::c_ulong = ioc(IOC_IN | IOC_OUT, 87, mem::size_of::<in6_ndireq>());
const SIOCSIFVNET: libc::c_ulong = ioc(IOC_IN | IOC_OUT, 90, mem::size_of::<libc::ifreq>());
const SIOCGIFINFO_IN6: libc::c_ulong = ioc(IOC_IN | IOC_OUT, 108, mem::size_of::<in6_ndireq>());
const SIOCIFDESTROY: libc::c_ulong = ioc(IOC_IN, 121, mem::size_of::<libc::ifreq>());
const SIOCGDRVSPEC: libc::c_ulong = ioc(IOC_IN | IOC_OUT, 123, mem::size_of::<libc::ifdrv>());
const SIOCSDRVSPEC: libc::c_ulong = ioc(IOC_IN, 123, mem::size_of::<libc::ifdrv>());
const SIOCIFCREATE2: libc::c_ulong = ioc(IOC_IN | IOC_OUT, 124, mem::size_of::<libc::ifreq>());

// <netinet6/nd6.h>
const ND6_IFF_ACCEPT_RTADV: u32 = 0x2;
const ND6_IFF_NO_DAD: u32 = 0x100;

#[repr(C)]
struct nd_ifinfo {
    linkmtu: u32,
    maxmtu: u32,
    basereachable: u32,
    reachable: u32,
    retrans: u32,
    flags: u32,
    recalctm: libc::c_int,
    chlim: u8,
    initialized: u8,
    randomseed0: [u8; 8],
    randomseed1: [u8; 8],
    randomid: [u8; 8],
}

#[repr(C)]
struct in6_ndireq {
    ifname: [libc::c_char; IFNAMSIZ],
    ndi: nd_ifinfo,
}

// <net/if_bridgevar.h>
const BRDGADD: libc::c_ulong = 0;
const BRDGGIFS: libc::c_ulong = 6;
const BRDGSIFPVID: libc::c_ulong = 31;
const BRDGGFLAGS: libc::c_ulong = 34;
const BRDGGDEFPVID: libc::c_ulong = 36;
const IFBRF_VLANFILTER: u32 = 1 << 0;

/// `struct ifbreq` from `<net/if_bridgevar.h>`.
#[repr(C)]
struct ifbreq {
    ifbr_ifsname: [libc::c_char; IFNAMSIZ],
    ifbr_ifsflags: u32,
    ifbr_stpflags: u32,
    ifbr_path_cost: u32,
    ifbr_portno: u8,
    ifbr_priority: u8,
    ifbr_proto: u8,
    ifbr_role: u8,
    ifbr_state: u8,
    ifbr_addrcnt: u32,
    ifbr_addrmax: u32,
    ifbr_addrexceeded: u32,
    ifbr_pvid: u16,
    ifbr_vlanproto: u16,
    pad: [u8; 28],
}

/// `struct ifbifconf`: the member list buffer for BRDGGIFS.
#[repr(C)]
struct ifbifconf {
    ifbic_len: u32,
    ifbic_buf: *mut ifbreq,
}

/// The names of a bridge's member interfaces.
pub fn bridge_members(bridge: &str) -> io::Result<Vec<String>> {
    let mut capacity = 16usize;
    loop {
        let mut reqs: Vec<ifbreq> = (0..capacity).map(|_| unsafe { mem::zeroed() }).collect();
        let mut conf = ifbifconf {
            ifbic_len: (capacity * mem::size_of::<ifbreq>()) as u32,
            ifbic_buf: reqs.as_mut_ptr(),
        };
        let mut drv: libc::ifdrv = unsafe { mem::zeroed() };
        set_name(&mut drv.ifd_name, bridge)?;
        drv.ifd_cmd = BRDGGIFS;
        drv.ifd_len = mem::size_of::<ifbifconf>();
        drv.ifd_data = &mut conf as *mut _ as *mut libc::c_void;
        ioctl(SIOCGDRVSPEC, &mut drv as *mut _ as *mut libc::c_void)?;
        let count = conf.ifbic_len as usize / mem::size_of::<ifbreq>();
        if count < capacity {
            return Ok(reqs
                .iter()
                .take(count)
                .map(|r| name_from(&r.ifbr_ifsname))
                .collect());
        }
        capacity *= 2;
    }
}

extern "C" {
    // <sys/linker.h>; not in the libc crate.
    fn kldload(file: *const libc::c_char) -> libc::c_int;
}

/// Create an interface from cloner `kind` ("bridge", "epair") and return
/// the name the kernel gave it. The cloner's module is loaded first if the
/// kernel does not know it yet, as ifconfig(8) does: a fresh host has no
/// if_bridge or if_epair, and SIOCIFCREATE2 then fails with EINVAL.
pub fn create_interface(kind: &str) -> io::Result<String> {
    let mut req = ifreq(kind)?;
    match ioctl(SIOCIFCREATE2, &mut req as *mut _ as *mut libc::c_void) {
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
            load_module(&format!("if_{kind}"))?;
            req = ifreq(kind)?;
            ioctl(SIOCIFCREATE2, &mut req as *mut _ as *mut libc::c_void)?;
        }
        res => res?,
    }
    Ok(name_from(&req.ifr_name))
}

/// Load kernel module `name`; already loaded is success.
fn load_module(name: &str) -> io::Result<()> {
    let name = CString::new(name)?;
    if unsafe { kldload(name.as_ptr()) } == -1 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(err);
        }
    }
    Ok(())
}

pub fn destroy_interface(name: &str) -> io::Result<()> {
    let mut req = ifreq(name)?;
    ioctl(SIOCIFDESTROY, &mut req as *mut _ as *mut libc::c_void)
}

pub fn rename_interface(name: &str, new_name: &str) -> io::Result<()> {
    check_name(new_name)?;
    let new_name = CString::new(new_name)?;
    let mut req = ifreq(name)?;
    req.ifr_ifru.ifru_data = new_name.as_ptr() as *mut libc::c_char;
    ioctl(SIOCSIFNAME, &mut req as *mut _ as *mut libc::c_void)
}

/// Set the interface description (`ifconfig <name> description <descr>`).
pub fn set_description(name: &str, descr: &str) -> io::Result<()> {
    let descr = CString::new(descr)?;
    let bytes = descr.as_bytes_with_nul();
    let mut req = ifreq(name)?;
    req.ifr_ifru.ifru_buffer = libc::ifreq_buffer {
        length: bytes.len(),
        buffer: bytes.as_ptr() as *mut libc::c_void,
    };
    ioctl(SIOCSIFDESCR, &mut req as *mut _ as *mut libc::c_void)
}

/// Read the interface description, returning an empty string when unset.
pub fn interface_description(name: &str) -> io::Result<String> {
    let mut cap = 256usize;
    loop {
        let mut buf = vec![0u8; cap];
        let mut req = ifreq(name)?;
        req.ifr_ifru.ifru_buffer = libc::ifreq_buffer {
            length: buf.len(),
            buffer: buf.as_mut_ptr() as *mut libc::c_void,
        };
        if let Err(err) = ioctl(SIOCGIFDESCR, &mut req as *mut _ as *mut libc::c_void) {
            if err.raw_os_error() == Some(libc::ENOMSG) {
                return Ok(String::new());
            }
            return Err(err);
        }
        let out_buf = unsafe { req.ifr_ifru.ifru_buffer };
        if out_buf.buffer.is_null() {
            if out_buf.length > cap && out_buf.length <= 65536 {
                cap = out_buf.length;
                continue;
            }
            return Ok(String::new());
        }
        let filled = out_buf.length.min(buf.len());
        let slice = &buf[..filled];
        let nul_pos = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        return Ok(String::from_utf8_lossy(&slice[..nul_pos]).into_owned());
    }
}

/// Move an interface into the vnet of jail `jid`. Its addresses are gone
/// afterwards; its MAC and MTU survive.
pub fn move_to_jail(name: &str, jid: libc::c_int) -> io::Result<()> {
    let mut req = ifreq(name)?;
    req.ifr_ifru.ifru_jid = jid;
    ioctl(SIOCSIFVNET, &mut req as *mut _ as *mut libc::c_void)
}

pub fn bridge_add_member(bridge: &str, member: &str) -> io::Result<()> {
    let mut breq: ifbreq = unsafe { mem::zeroed() };
    set_name(&mut breq.ifbr_ifsname, member)?;
    let mut drv: libc::ifdrv = unsafe { mem::zeroed() };
    set_name(&mut drv.ifd_name, bridge)?;
    drv.ifd_cmd = BRDGADD;
    drv.ifd_len = mem::size_of::<ifbreq>();
    drv.ifd_data = &mut breq as *mut _ as *mut libc::c_void;
    ioctl(SIOCSDRVSPEC, &mut drv as *mut _ as *mut libc::c_void)
}

/// Return whether `ifconfig <bridge> vlanfilter` (`IFBRF_VLANFILTER`) is enabled.
/// On FreeBSD < 15.0 (where `BRDGGFLAGS` does not exist and returns `EINVAL`),
/// returns `Ok(false)`.
pub fn bridge_has_vlanfilter(bridge: &str) -> io::Result<bool> {
    let mut flags: u32 = 0;
    let mut drv: libc::ifdrv = unsafe { mem::zeroed() };
    set_name(&mut drv.ifd_name, bridge)?;
    drv.ifd_cmd = BRDGGFLAGS;
    drv.ifd_len = mem::size_of::<u32>();
    drv.ifd_data = &mut flags as *mut _ as *mut libc::c_void;
    match ioctl(SIOCGDRVSPEC, &mut drv as *mut _ as *mut libc::c_void) {
        Ok(()) => Ok((flags & IFBRF_VLANFILTER) != 0),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EINVAL | libc::ENOTTY | libc::EOPNOTSUPP)
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Return the bridge's `defuntagged` default PVID (`BRDGGDEFPVID`), or `0` if unset.
pub fn bridge_default_pvid(bridge: &str) -> io::Result<u16> {
    // `struct ifbrparam` is a 4-byte union (`uint32_t` / `uint16_t` / `uint8_t`);
    // `[u16; 2]` reads `ifbrpu_int16` at offset 0 on both little- and big-endian.
    let mut param = [0u16; 2];
    let mut drv: libc::ifdrv = unsafe { mem::zeroed() };
    set_name(&mut drv.ifd_name, bridge)?;
    drv.ifd_cmd = BRDGGDEFPVID;
    drv.ifd_len = mem::size_of_val(&param);
    drv.ifd_data = param.as_mut_ptr() as *mut libc::c_void;
    match ioctl(SIOCGDRVSPEC, &mut drv as *mut _ as *mut libc::c_void) {
        Ok(()) => Ok(param[0]),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EINVAL | libc::ENOTTY | libc::EOPNOTSUPP)
            ) =>
        {
            Ok(0)
        }
        Err(e) => Err(e),
    }
}

/// Return whether attaching a member without `-o vlan=` would drop all untagged
/// frames on `bridge` (`vlanfilter` enabled with no `defuntagged` PVID).
pub fn bridge_requires_explicit_vlan(bridge: &str) -> io::Result<bool> {
    if !bridge_has_vlanfilter(bridge)? {
        return Ok(false);
    }
    Ok(bridge_default_pvid(bridge)? == 0)
}

/// Set the untagged PVID (`ifconfig <bridge> untagged <member> <pvid>`) on a
/// bridge member port (`BRDGSIFPVID`). Callers validate `1..=4094` and
/// `bridge_has_vlanfilter` beforehand.
pub fn bridge_set_pvid(bridge: &str, member: &str, pvid: u16) -> io::Result<()> {
    let mut breq: ifbreq = unsafe { mem::zeroed() };
    set_name(&mut breq.ifbr_ifsname, member)?;
    breq.ifbr_pvid = pvid;
    let mut drv: libc::ifdrv = unsafe { mem::zeroed() };
    set_name(&mut drv.ifd_name, bridge)?;
    drv.ifd_cmd = BRDGSIFPVID;
    drv.ifd_len = mem::size_of::<ifbreq>();
    drv.ifd_data = &mut breq as *mut _ as *mut libc::c_void;
    ioctl(SIOCSDRVSPEC, &mut drv as *mut _ as *mut libc::c_void)
}

/// Update IPv6 Neighbor Discovery flags on `name` (disabling DAD and/or RA
/// acceptance, matching Linux `accept_dad=0` / `accept_ra=0`). Returns `Ok(())`
/// when the kernel or jail lacks `AF_INET6`.
pub fn configure_ipv6_nd(name: &str, disable_dad: bool, disable_ra: bool) -> io::Result<()> {
    let mut req: in6_ndireq = unsafe { mem::zeroed() };
    set_name(&mut req.ifname, name)?;
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::EAFNOSUPPORT) | Some(libc::EPROTONOSUPPORT)
        ) {
            return Ok(());
        }
        return Err(err);
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if unsafe { libc::ioctl(fd.as_raw_fd(), SIOCGIFINFO_IN6, &mut req) } < 0 {
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::EAFNOSUPPORT) | Some(libc::EOPNOTSUPP) | Some(libc::ENXIO)
        ) {
            return Ok(());
        }
        return Err(err);
    }
    let mut flags = req.ndi.flags;
    if disable_dad {
        flags |= ND6_IFF_NO_DAD;
    }
    if disable_ra {
        flags &= !ND6_IFF_ACCEPT_RTADV;
    }
    if flags == req.ndi.flags {
        return Ok(());
    }
    req.ndi.flags = flags;
    if unsafe { libc::ioctl(fd.as_raw_fd(), SIOCSIFINFO_FLAGS, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The name of the interface with `index` in the current vnet.
pub fn interface_name(index: u32) -> io::Result<String> {
    let mut buf = [0 as libc::c_char; IFNAMSIZ];
    let res = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    if res.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(name_from(&buf))
}

fn ifreq(name: &str) -> io::Result<libc::ifreq> {
    let mut req: libc::ifreq = unsafe { mem::zeroed() };
    set_name(&mut req.ifr_name, name)?;
    Ok(req)
}

fn check_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() >= IFNAMSIZ || name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("bad interface name {name:?}"),
        ));
    }
    Ok(())
}

fn set_name(dst: &mut [libc::c_char; IFNAMSIZ], name: &str) -> io::Result<()> {
    check_name(name)?;
    for (d, s) in dst.iter_mut().zip(name.bytes()) {
        *d = s as libc::c_char;
    }
    Ok(())
}

fn name_from(buf: &[libc::c_char; IFNAMSIZ]) -> String {
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

fn ioctl(request: libc::c_ulong, arg: *mut libc::c_void) -> io::Result<()> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if unsafe { libc::ioctl(fd.as_raw_fd(), request, arg) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Values printed by a C program from the system headers.
    #[test]
    fn ioctl_numbers_match_the_headers() {
        assert_eq!(SIOCSIFNAME, 0x8020_6928);
        assert_eq!(SIOCSIFDESCR, 0x8020_6929);
        assert_eq!(SIOCGIFDESCR, 0xc020_692a);
        assert_eq!(SIOCSIFINFO_FLAGS, 0xc048_6957);
        assert_eq!(SIOCSIFVNET, 0xc020_695a);
        assert_eq!(SIOCGIFINFO_IN6, 0xc048_696c);
        assert_eq!(SIOCSDRVSPEC, 0x8028_697b);
        assert_eq!(SIOCGDRVSPEC, 0xc028_697b);
        assert_eq!(SIOCIFCREATE2, 0xc020_697c);
        assert_eq!(SIOCIFDESTROY, 0x8020_6979);
        assert_eq!(mem::size_of::<ifbreq>(), 80);
        assert_eq!(mem::align_of::<ifbreq>(), 4);
        assert_eq!(mem::offset_of!(ifbreq, ifbr_pvid), 48);
        assert_eq!(mem::size_of::<nd_ifinfo>(), 56);
        assert_eq!(mem::size_of::<in6_ndireq>(), 72);
    }

    #[test]
    fn names_are_checked_before_the_kernel_sees_them() {
        for bad in ["", "a\0b", "x".repeat(IFNAMSIZ).as_str()] {
            assert_eq!(
                check_name(bad).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert!(check_name("epair0a").is_ok());
    }
}
