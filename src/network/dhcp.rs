use crate::error::{ErrorWrap, NetavarkError, NetavarkResult};
use crate::network::types::NetAddress;
use ipnet::IpNet;
use std::net::IpAddr;
use std::str::FromStr;

use crate::dhcp_proxy::lib::g_rpc::NetworkConfig;
#[cfg(not(target_os = "freebsd"))]
use crate::dhcp_proxy::proxy_conf::DEFAULT_UDS_PATH;
#[cfg(target_os = "freebsd")]
use crate::dhcp_proxy::proxy_conf::{get_proxy_sock_fqname, get_run_dir};

use super::core_utils;
use super::driver::DriverInfo;
use crate::network::netlink::{ContainerNs, Socket};
use crate::network::netlink_route::{LinkID, NetlinkRoute};

pub type DhcpLeaseInfo = (Vec<NetAddress>, Option<Vec<IpAddr>>, Option<Vec<String>>);

/// dhcp performs the connection to the nv-proxy over grpc where it
/// requests it to perform a lease via the host's network interface
/// but passes it the network interface from the container netns.:w
///
///
/// # Arguments
///
/// * `host_network_interface`:  host interface name in &str
/// * `container_network_interface`: container network interface (eth0)
/// * `ns_path`: path to the container netns
/// * `container_macvlan_mac`: mac address of the container network interface above.
///
/// returns: Result<Vec<NetAddress, Global>, NetavarkError>
///
/// # Examples
///
/// ```
///
/// ```
pub fn get_dhcp_lease(
    host_network_interface: &str,
    container_network_interface: &str,
    ns_path: &str,
    container_macvlan_mac: &str,
    container_hostname: &str,
    container_id: &str,
    no_default_route: bool,
) -> NetavarkResult<DhcpLeaseInfo> {
    let nvp_config = NetworkConfig {
        host_iface: host_network_interface.to_string(),
        // TODO add in domain name support
        domain_name: "".to_string(),
        host_name: container_hostname.to_string(),
        version: 0,
        ns_path: ns_path.to_string(),
        container_iface: container_network_interface.to_string(),
        container_mac_addr: container_macvlan_mac.to_string(),
        container_id: container_id.to_string(),
        no_default_route,
    };
    #[cfg(not(target_os = "freebsd"))]
    let lease = match tokio::task::LocalSet::new().block_on(
        match &tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
        {
            Ok(r) => r,
            Err(e) => {
                return Err(NetavarkError::msg(format!("unable to build thread: {e}")));
            }
        },
        nvp_config.get_lease(DEFAULT_UDS_PATH),
    ) {
        Ok(l) => l,
        Err(e) => {
            return Err(NetavarkError::msg(format!("unable to obtain lease: {e}")));
        }
    };
    #[cfg(target_os = "freebsd")]
    let lease = get_dhcp_lease_freebsd(nvp_config)?;

    // Note: technically DHCP can return multiple gateways but
    // we are just plucking the one. gw may also not exist.
    let gw = if !lease.gateways.is_empty() {
        match IpAddr::from_str(&lease.gateways[0]) {
            Ok(g) => Some(g),
            Err(e) => {
                return Err(NetavarkError::msg(format!("bad gateway address: {e}")));
            }
        }
    } else {
        None
    };

    let dns_servers = if !lease.dns_servers.is_empty() {
        let servers = lease
            .dns_servers
            .into_iter()
            .map(|d| match IpAddr::from_str(&d) {
                Ok(d) => Ok(d),
                Err(e) => Err(NetavarkError::msg(format!("bad dns address: {e}"))),
            })
            .collect::<Result<Vec<IpAddr>, NetavarkError>>()?;
        Some(servers)
    } else {
        None
    };
    let domain_name = if !lease.domain_name.is_empty() {
        Some(vec![lease.domain_name])
    } else {
        None
    };

    let ip_addr = match IpAddr::from_str(&lease.yiaddr) {
        Ok(i) => i,
        Err(e) => return Err(NetavarkError::Message(e.to_string())),
    };
    let subnet_mask = match std::net::Ipv4Addr::from_str(&lease.subnet_mask) {
        Ok(s) => s,
        Err(e) => return Err(NetavarkError::Message(e.to_string())),
    };

    let prefix_len = u32::from(subnet_mask).count_ones();
    let ip = match IpNet::new(ip_addr, prefix_len as u8) {
        Ok(i) => i,
        Err(e) => return Err(NetavarkError::msg(e.to_string())),
    };
    let ns = NetAddress {
        gateway: gw,
        ipnet: ip,
    };

    Ok((vec![ns], dns_servers, domain_name))
}

pub fn release_dhcp_lease(
    host_network_interface: &str,
    container_network_interface: &str,
    ns_path: &str,
    container_macvlan_mac: &str,
) -> NetavarkResult<()> {
    let nvp_config = NetworkConfig {
        host_iface: host_network_interface.to_string(),
        // TODO add in domain name support
        domain_name: "".to_string(),
        host_name: "".to_string(),
        version: 0,
        ns_path: ns_path.to_string(),
        container_iface: container_network_interface.to_string(),
        container_mac_addr: container_macvlan_mac.to_string(),
        container_id: "".to_string(),
        no_default_route: false,
    };
    #[cfg(not(target_os = "freebsd"))]
    match tokio::task::LocalSet::new().block_on(
        match &tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
        {
            Ok(r) => r,
            Err(e) => {
                return Err(NetavarkError::msg(format!("unable to build thread: {e}")));
            }
        },
        nvp_config.drop_lease(DEFAULT_UDS_PATH),
    ) {
        Ok(_) => {}
        Err(e) => {
            return Err(NetavarkError::Message(e.to_string()));
        }
    };
    #[cfg(target_os = "freebsd")]
    release_dhcp_lease_freebsd(nvp_config)?;
    Ok(())
}

pub fn dhcp_teardown(
    info: &DriverInfo,
    sock: &mut Socket<NetlinkRoute, ContainerNs>,
) -> NetavarkResult<()> {
    let ipam = core_utils::get_ipam_addresses(info.per_network_opts, info.network)?;
    let if_name = info.per_network_opts.interface_name.clone();

    // If we are using DHCP, we need to at least call to the proxy so that
    // the proxy's cache can get updated and the current lease can be released.
    if ipam.dhcp_enabled {
        let dev = match sock.get_link(LinkID::Name(if_name)) {
            Ok(dev) => dev,
            #[cfg(target_os = "freebsd")]
            Err(NetavarkError::Netlink(e)) if -e.raw_code() == libc::ENODEV => {
                log::debug!(
                    "container interface {} already gone during DHCP teardown; evicting proxy task",
                    info.per_network_opts.interface_name
                );
                return release_dhcp_lease(
                    &info.network.network_interface.clone().unwrap_or_default(),
                    &info.per_network_opts.interface_name,
                    info.netns_path,
                    "",
                );
            }
            Err(err) => {
                return Err(err).wrap(format!(
                    "get container interface {}",
                    info.per_network_opts.interface_name
                ));
            }
        };

        let container_mac_address = core_utils::get_mac_address(dev.attributes)?;
        release_dhcp_lease(
            &info.network.network_interface.clone().unwrap_or_default(),
            &info.per_network_opts.interface_name,
            info.netns_path,
            &container_mac_address,
        )?
    }
    Ok(())
}

/// Evict any active DHCP lease/BPF fd from `netavark dhcp-proxy` when the
/// container's VNET jail was already destroyed before `netavark teardown` ran.
#[cfg(target_os = "freebsd")]
pub fn dhcp_teardown_without_netns(info: &DriverInfo) -> NetavarkResult<()> {
    let ipam = core_utils::get_ipam_addresses(info.per_network_opts, info.network)?;
    if ipam.dhcp_enabled {
        release_dhcp_lease(
            &info.network.network_interface.clone().unwrap_or_default(),
            &info.per_network_opts.interface_name,
            info.netns_path,
            "",
        )?;
    }
    Ok(())
}

#[cfg(target_os = "freebsd")]
fn block_on_freebsd_proxy<T>(
    fut: impl std::future::Future<Output = NetavarkResult<T>>,
) -> NetavarkResult<T> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| NetavarkError::msg(format!("unable to build thread: {e}")))?;
    tokio::task::LocalSet::new().block_on(&rt, fut)
}

#[cfg(target_os = "freebsd")]
fn get_dhcp_lease_freebsd(
    nvp_config: NetworkConfig,
) -> NetavarkResult<crate::dhcp_proxy::lib::g_rpc::Lease> {
    let uds_path = get_proxy_sock_fqname(None);
    let uds_str = uds_path.to_string_lossy().into_owned();
    for attempt in 0..2 {
        ensure_freebsd_dhcp_proxy(&uds_path)?;
        match block_on_freebsd_proxy(nvp_config.clone().get_lease(&uds_str)) {
            Ok(lease) => return Ok(lease),
            // If the proxy hit its inactivity timeout right between our socket
            // probe and the gRPC request, respawn and retry once.
            Err(_)
                if attempt == 0 && std::os::unix::net::UnixStream::connect(&uds_path).is_err() =>
            {
                continue;
            }
            Err(e) => return Err(NetavarkError::msg(format!("unable to obtain lease: {e}"))),
        }
    }
    unreachable!()
}

#[cfg(target_os = "freebsd")]
fn release_dhcp_lease_freebsd(nvp_config: NetworkConfig) -> NetavarkResult<()> {
    let uds_path = get_proxy_sock_fqname(None);
    if std::os::unix::net::UnixStream::connect(&uds_path).is_err() {
        return Ok(());
    }
    let uds_str = uds_path.to_string_lossy().into_owned();
    match block_on_freebsd_proxy(nvp_config.drop_lease(&uds_str)) {
        Ok(_) => Ok(()),
        // If the proxy exited on its inactivity timeout between our socket probe
        // and the gRPC call, no active lease remains in the proxy.
        Err(_) if std::os::unix::net::UnixStream::connect(&uds_path).is_err() => Ok(()),
        Err(e) => Err(NetavarkError::Message(e.to_string())),
    }
}

/// FreeBSD has no systemd socket activation; auto-start `netavark dhcp-proxy`
/// on demand under an exclusive flock if `nv-proxy.sock` is absent or stale.
#[cfg(target_os = "freebsd")]
fn ensure_freebsd_dhcp_proxy(uds_path: &std::path::Path) -> NetavarkResult<()> {
    use fs2::FileExt;
    use std::fs::{self, OpenOptions};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    if UnixStream::connect(uds_path).is_ok() {
        return Ok(());
    }

    let run_dir = uds_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from(get_run_dir(None)));
    fs::create_dir_all(&run_dir).map_err(|e| {
        NetavarkError::msg(format!(
            "create dhcp-proxy run dir {}: {e}",
            run_dir.display()
        ))
    })?;

    let lock_path = run_dir.join("nv-proxy.lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| NetavarkError::msg(format!("open {}: {e}", lock_path.display())))?;
    lock_file
        .lock_exclusive()
        .map_err(|e| NetavarkError::msg(format!("lock {}: {e}", lock_path.display())))?;

    if UnixStream::connect(uds_path).is_ok() {
        return Ok(());
    }

    let stderr_cfg = OpenOptions::new()
        .create(true)
        .append(true)
        .open(run_dir.join("nv-proxy.log"))
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());

    let exe = std::env::current_exe()
        .map_err(|e| NetavarkError::msg(format!("resolve netavark executable path: {e}")))?;
    let mut cmd = Command::new(&exe);
    cmd.arg("dhcp-proxy")
        .arg("--dir")
        .arg(&run_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr_cfg);

    // Detach into a new session and mark any inherited descriptors FD_CLOEXEC
    // (preserving Rust std's own CLOEXEC exec-error pipe while preventing
    // non-CLOEXEC caller pipes from holding `netavark setup` open).
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            for fd in 3..64 {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                }
            }
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| NetavarkError::msg(format!("spawn {} dhcp-proxy: {e}", exe.display())))?;

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if UnixStream::connect(uds_path).is_ok() {
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(NetavarkError::msg(format!(
                "netavark dhcp-proxy exited early with {status}"
            )));
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    Err(NetavarkError::msg(format!(
        "timed out waiting for netavark dhcp-proxy socket {}",
        uds_path.display()
    )))
}
