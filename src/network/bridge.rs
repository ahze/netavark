use std::{
    collections::HashMap,
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::dns::aardvark::SafeString;
#[cfg(not(target_os = "freebsd"))]
use crate::firewall::state::remove_fw_config;
use crate::network::core_utils::get_default_route_interface;
#[cfg(target_os = "linux")]
use crate::network::core_utils::is_using_systemd;
use crate::network::dhcp::{dhcp_teardown, get_dhcp_lease};
use crate::network::netlink::{ContainerNs, Socket};
#[cfg(target_os = "linux")]
use crate::network::netlink_route::parse_create_link_options;
use crate::network::netlink_route::{CreateLinkOptions, LinkID, NetlinkRoute};
#[cfg(not(target_os = "linux"))]
use crate::wrap;
use crate::{
    dns::aardvark::AardvarkEntry,
    error::{ErrorWrap, NetavarkError, NetavarkErrorList, NetavarkResult},
    firewall::{state::write_fw_config, MAX_HASH_SIZE},
    network::{constants, types},
};
#[cfg(target_os = "linux")]
use crate::{
    exec_netns,
    network::{netlink_netfilter::flush_udp_conntrack, sysctl::disable_ipv6_autoconf},
};
use ipnet::IpNet;
use log::{debug, error};
#[cfg(target_os = "linux")]
use netlink_packet_route::link::{BridgeVlanInfoFlags, InfoVeth};
use netlink_packet_route::link::{
    InfoBridge, InfoData, InfoKind, LinkAttribute, LinkInfo, LinkMessage,
};
use netlink_packet_route::AddressFamily;
use netlink_packet_route::{
    address::{AddressAttribute, AddressScope},
    link::InfoVrf,
};

use super::{
    constants::{
        ISOLATE_OPTION_FALSE, ISOLATE_OPTION_STRICT, ISOLATE_OPTION_TRUE,
        NO_CONTAINER_INTERFACE_ERROR, OPTION_HOST_INTERFACE_NAME, OPTION_ISOLATE, OPTION_METRIC,
        OPTION_MODE, OPTION_MTU, OPTION_NO_DEFAULT_ROUTE, OPTION_OUTBOUND_ADDR4,
        OPTION_OUTBOUND_ADDR6, OPTION_VLAN, OPTION_VRF, VALID_BRIDGE_OPTS,
    },
    core_utils::{self, get_ipam_addresses, parse_option, CoreUtils},
    driver::{self, DriverInfo},
    internal_types::{
        IPAMAddresses, IsolateOption, PortForwardConfig, SetupNetwork, TearDownNetwork,
        TeardownPortForward,
    },
    sysctl,
    types::StatusBlock,
};
#[cfg(target_os = "linux")]
use crate::network::core_utils::join_netns;
use crate::network::netns::NetnsRef;

const NO_BRIDGE_NAME_ERROR: &str = "no bridge interface name given";

#[derive(Clone, Copy, PartialEq)]
enum BridgeMode {
    /// The bridge is managed by netavark.
    Managed,
    /// The bridge was created externally and we only add/remove veths.
    Unmanaged,
}

struct InternalData {
    /// interface name of the veth pair inside the container netns
    container_interface_name: String,
    /// interace name of the veth pair in the host netns
    host_interface_name: String,
    /// interface name of the bridge for on the host
    bridge_interface_name: String,
    /// static mac address
    mac_address: Option<Vec<u8>>,
    /// ip addresses
    ipam: IPAMAddresses,
    /// mtu for the network interfaces (0 if default)
    mtu: u32,
    /// if this network should be isolated from others
    isolate: IsolateOption,
    /// Route metric for any default routes added for the network
    metric: Option<u32>,
    /// Management mode of the bridge.
    mode: BridgeMode,
    /// if set, no default gateway will be added
    no_default_route: bool,
    /// sef vrf for bridge
    vrf: Option<String>,
    /// vlan id of the interface attached to the bridge
    vlan: Option<u16>,
    /// outbound IPv4 address for SNAT
    outbound_addr4: Option<Ipv4Addr>,
    /// outbound IPv6 address for SNAT
    outbound_addr6: Option<Ipv6Addr>,
}

pub struct Bridge<'a> {
    info: DriverInfo<'a>,
    data: Option<InternalData>,
}

struct CreateInterfacesResult {
    /// The MAC address of the container's veth interface.
    mac_address: String,
    /// An optional writer for creating a sysctl.d config file.
    /// This is only created when a new bridge is created.
    sysctl_writer: Option<sysctl::SysctlDWriter<'static, String, String>>,
    /// The interface index of the bridge.
    bridge_index: u32,
}

impl<'a> Bridge<'a> {
    pub fn new(info: DriverInfo<'a>) -> Self {
        Bridge { info, data: None }
    }
}

impl driver::NetworkDriver for Bridge<'_> {
    fn network_name(&self) -> String {
        self.info.network.name.clone()
    }

    fn validate(&mut self) -> NetavarkResult<()> {
        let bridge_name = get_interface_name(self.info.network.network_interface.clone())?;
        if self.info.per_network_opts.interface_name.is_empty() {
            return Err(NetavarkError::msg(NO_CONTAINER_INTERFACE_ERROR));
        }
        let ipam = get_ipam_addresses(self.info.per_network_opts, self.info.network)?;

        let opts = parse_bridge_opts(&self.info.network.options, false)?;
        let mode: Option<String> = opts.mode.clone();
        let mtu: u32 = opts.mtu.unwrap_or(0);
        let isolate: IsolateOption = opts.isolate;
        let metric: u32 = opts.metric.unwrap_or(100);
        let no_default_route: bool = opts.no_default_route.unwrap_or(false);
        let vrf: Option<String> = opts.vrf.clone();
        let vlan: Option<u16> = opts.vlan;
        #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
        if vlan.is_some() {
            return Err(NetavarkError::msg(
                "the vlan option is not supported on this platform",
            ));
        }

        let host_interface_name = parse_option(
            &self.info.per_network_opts.options,
            OPTION_HOST_INTERFACE_NAME,
        )?
        .unwrap_or_else(|| "".to_string());

        let static_mac = match &self.info.per_network_opts.static_mac {
            Some(mac) => Some(CoreUtils::decode_address_from_hex(mac)?),
            None => None,
        };

        let mode = get_bridge_mode_from_string(mode.as_deref())?;

        #[cfg(target_os = "freebsd")]
        if let Some(vid) = vlan {
            if vid == 0 {
                return Err(NetavarkError::msg(
                    "vlan must be between 1 and 4094 on FreeBSD",
                ));
            }
            if let BridgeMode::Managed = mode {
                return Err(NetavarkError::msg(
                    "cannot use vlan option without using the option mode=unmanaged on FreeBSD",
                ));
            }
        }

        // Cannot chain both conditions with "&&"
        // until https://github.com/rust-lang/rust/issues/53667 is stable
        if ipam.dhcp_enabled {
            if let BridgeMode::Managed = mode {
                return Err(NetavarkError::msg(
                    "cannot use dhcp ipam driver without using the option mode=unmanaged",
                ));
            }
        }

        // Parse outbound address options early to catch errors
        let outbound_addr4: Option<Ipv4Addr> =
            parse_option(&self.info.network.options, OPTION_OUTBOUND_ADDR4)?;
        let outbound_addr6: Option<Ipv6Addr> =
            parse_option(&self.info.network.options, OPTION_OUTBOUND_ADDR6)?;

        #[cfg(target_os = "freebsd")]
        if matches!(mode, BridgeMode::Managed)
            && !self.info.network.internal
            && self.info.firewall.driver_name() == crate::firewall::PF
        {
            crate::firewall::pf::validate_port_mappings(self.info.port_mappings)?;
        }

        self.data = Some(InternalData {
            bridge_interface_name: bridge_name,
            container_interface_name: self.info.per_network_opts.interface_name.clone(),
            host_interface_name,
            mac_address: static_mac,
            ipam,
            mtu,
            isolate,
            metric: Some(metric),
            mode,
            no_default_route,
            vrf,
            vlan,
            outbound_addr4,
            outbound_addr6,
        });
        Ok(())
    }

    fn setup(
        &self,
        netlink_sockets: (
            &mut Socket<NetlinkRoute>,
            &mut Socket<NetlinkRoute, ContainerNs>,
        ),
    ) -> NetavarkResult<(StatusBlock, Option<AardvarkEntry<'_>>)> {
        let data = match &self.data {
            Some(d) => d,
            None => return Err(NetavarkError::msg("must call validate() before setup()")),
        };

        debug!("Setup network {}", self.info.network.name);
        debug!(
            "Container interface name: {} with IP addresses {:?}",
            data.container_interface_name, data.ipam.container_addresses
        );
        debug!(
            "Bridge name: {} with IP addresses {:?}",
            data.bridge_interface_name, data.ipam.gateway_addresses
        );

        let (host_sock, netns_sock) = netlink_sockets;

        let CreateInterfacesResult {
            mac_address: container_veth_mac,
            sysctl_writer,
            bridge_index,
        } = create_interfaces(
            host_sock,
            netns_sock,
            data,
            self.info.network.internal,
            self.info.rootless,
            self.info.netns_host,
            self.info
                .netns_container
                .ok_or_else(|| NetavarkError::msg("netns_container required for setup"))?,
            self.info.container_id,
        )?;

        match self.finish_setup(
            host_sock,
            data,
            container_veth_mac,
            sysctl_writer,
            bridge_index,
        ) {
            Ok(res) => Ok(res),
            Err(err) => {
                // Bridge::setup can fail after create_interfaces created the
                // veth/epair (and possibly a managed bridge), and Setup::exec
                // only tears down drivers 0..i-1. Clean up this driver's own
                // interfaces and bridge state before returning the error.
                let mut rollback_errs = NetavarkErrorList::new();
                let deleted_veth = self.netns_teardown(netns_sock, &mut rollback_errs);
                self.host_teardown(host_sock, !deleted_veth, &mut rollback_errs);
                if !rollback_errs.is_empty() {
                    debug!("errors rolling back failed bridge setup: {rollback_errs:?}");
                }
                Err(err)
            }
        }
    }

    fn teardown(
        &self,
        netlink_sockets: (
            &mut Socket<NetlinkRoute>,
            Option<&mut Socket<NetlinkRoute, ContainerNs>>,
        ),
    ) -> NetavarkResult<()> {
        let (host_sock, netns_sock) = netlink_sockets;

        let mut error_list = NetavarkErrorList::new();

        let need_orphan_sweep = if let Some(netns_sock) = netns_sock {
            !self.netns_teardown(netns_sock, &mut error_list)
        } else {
            #[cfg(target_os = "freebsd")]
            if let Err(err) = crate::network::dhcp::dhcp_teardown_without_netns(&self.info) {
                error_list.push(err);
            }
            true
        };
        self.host_teardown(host_sock, need_orphan_sweep, &mut error_list);

        if !error_list.is_empty() {
            return Err(NetavarkError::List(error_list));
        }

        Ok(())
    }
}

impl<'a> Bridge<'a> {
    fn finish_setup(
        &'a self,
        host_sock: &mut Socket<NetlinkRoute>,
        data: &InternalData,
        container_veth_mac: String,
        sysctl_writer: Option<sysctl::SysctlDWriter<'static, String, String>>,
        bridge_index: u32,
    ) -> NetavarkResult<(StatusBlock, Option<AardvarkEntry<'a>>)> {
        //  StatusBlock response
        let mut response = types::StatusBlock {
            dns_server_ips: Some(Vec::<IpAddr>::new()),
            dns_search_domains: Some(Vec::<String>::new()),
            interfaces: Some(HashMap::new()),
        };
        // interfaces map, but we only ever expect one, for response
        let mut interfaces: HashMap<String, types::NetInterface> = HashMap::new();

        // if dhcp is enabled, we need to call the dhcp proxy to perform
        // a dhcp lease.  it will also perform the IP address assignment
        // to the container interface.
        let subnets = if data.ipam.dhcp_enabled {
            let (subnets, dns_servers, domain_name) = get_dhcp_lease(
                &data.bridge_interface_name,
                &data.container_interface_name,
                self.info.netns_path,
                &container_veth_mac,
                self.info.container_hostname.as_deref().unwrap_or(""),
                self.info.container_id,
                data.no_default_route || self.info.network.internal,
            )?;
            // do not overwrite dns servers set by dns podman flag
            if !self.info.container_dns_servers.is_some() {
                response.dns_server_ips = dns_servers;
            }
            if domain_name.is_some() {
                response.dns_search_domains = domain_name;
            }
            subnets
        } else {
            data.ipam.net_addresses.clone()
        };

        let interface = types::NetInterface {
            mac_address: container_veth_mac,
            subnets: Option::from(subnets),
        };
        #[cfg(target_os = "freebsd")]
        let dhcp_container_addrs: Vec<IpNet>;
        #[cfg(target_os = "freebsd")]
        let active_container_addrs: &[IpNet] = if data.ipam.dhcp_enabled {
            dhcp_container_addrs = interface
                .subnets
                .as_ref()
                .map(|s| s.iter().map(|n| n.ipnet).collect())
                .unwrap_or_default();
            &dhcp_container_addrs
        } else {
            &data.ipam.container_addresses
        };
        #[cfg(not(target_os = "freebsd"))]
        let active_container_addrs: &[IpNet] = &data.ipam.container_addresses;

        // Add interface to interfaces (part of StatusBlock)
        interfaces.insert(data.container_interface_name.clone(), interface);
        let _ = response.interfaces.insert(interfaces);
        let aardvark_entry = if core_utils::network_uses_aardvark_dns(self.info.network) {
            let _ = response
                .dns_server_ips
                .insert(data.ipam.nameservers.clone());
            // Note: this is being added so podman setup is backward compatible with the design
            // which we had with dnsname/dnsmasq.
            let _ = response
                .dns_search_domains
                .insert(vec![constants::PODMAN_DEFAULT_SEARCH_DOMAIN.to_string()]);

            let mut ipv4 = Vec::new();
            let mut ipv6 = Vec::new();
            for ipnet in active_container_addrs {
                match ipnet.addr() {
                    IpAddr::V4(v4) => {
                        ipv4.push(v4);
                    }
                    IpAddr::V6(v6) => {
                        ipv6.push(v6);
                    }
                }
            }

            // get size so we can preallocate the vector which is more efficient
            let len = match &self.info.per_network_opts.aliases {
                Some(n) => n.len() + 1,
                None => 1,
            };
            let mut names = Vec::with_capacity(len);
            maybe_add_alias(&mut names, self.info.container_name);
            if let Some(aliases) = &self.info.per_network_opts.aliases {
                for name in aliases {
                    maybe_add_alias(&mut names, name);
                }
            }

            // Fixes #1177: In unmanaged mode, the gateway IP may not be on the host.
            // We need to find an IP on the bridge itself for aardvark-dns to bind to.
            let bind_addr: Vec<IpAddr> = if data.mode == BridgeMode::Unmanaged {
                let addr_msgs = host_sock.dump_addresses(Some(bridge_index))?;

                let addresses: Vec<IpAddr> = addr_msgs
                    .into_iter()
                    .filter_map(|addr_msg| {
                        // address is either a IPv4 address, or it's an IPv6 address that is not a link-local address.
                        if (addr_msg.header.family == AddressFamily::Inet6
                            && addr_msg.header.scope != AddressScope::Link)
                            || addr_msg.header.family == AddressFamily::Inet
                        {
                            addr_msg.attributes.into_iter().find_map(|attr| {
                                if let AddressAttribute::Address(ip) = attr {
                                    Some(ip)
                                } else {
                                    None
                                }
                            })
                        } else {
                            None
                        }
                    })
                    .collect();
                if addresses.is_empty() {
                    return Err(NetavarkError::msg(format!("bridge '{}' in unmanaged mode has no usable IP addresses. Aardvark-dns requires at least one address (should not be an IPv6 link-local address) to bind to. Please add an IP address or disable DNS for this network (--disable-dns).", data.bridge_interface_name)));
                }
                response.dns_server_ips = Some(addresses.clone());
                addresses
            } else {
                data.ipam
                    .gateway_addresses
                    .iter()
                    .map(|ipnet| ipnet.addr())
                    .collect()
            };

            match self.info.container_id.as_str().try_into() {
                Ok(id) => Some(AardvarkEntry {
                    network_name: &self.info.network.name,
                    container_id: id,
                    network_gateways: bind_addr,
                    network_dns_servers: &self.info.network.network_dns_servers,
                    container_ips_v4: ipv4,
                    container_ips_v6: ipv6,
                    container_names: names,
                    container_dns_servers: self.info.container_dns_servers,
                    is_internal: self.info.network.internal,
                }),
                Err(err) => {
                    log::warn!("invalid container id {}: {err}", self.info.container_id);
                    None
                }
            }
        } else {
            // If --dns-enable=false and --dns was set then return following DNS servers
            // in status_block so podman can use these and populate resolv.conf
            if let Some(container_dns_servers) = self.info.container_dns_servers {
                let _ = response
                    .dns_server_ips
                    .insert(container_dns_servers.clone());
            }
            None
        };

        if let BridgeMode::Managed = data.mode {
            // Internal networks also need firewall rules: per-bridge forwarding
            // sysctls do not stop IPv6 forwarding, so isolation must be enforced
            // with drop rules.
            self.setup_firewall(data)?
        } else {
            #[cfg(target_os = "freebsd")]
            if self.info.dns_port != 53 && self.info.firewall.driver_name() == crate::firewall::PF {
                if let Some(ref entry) = aardvark_entry {
                    if std::path::Path::new("/dev/pf").exists() {
                        self.setup_unmanaged_dns_redirect(
                            active_container_addrs,
                            &entry.network_gateways,
                        )?;
                    } else {
                        log::warn!(
                            "/dev/pf is not present; skipping unmanaged bridge DNS redirect to port {}",
                            self.info.dns_port
                        );
                    }
                }
            }
        }
        if let Some(w) = sysctl_writer {
            w.commit();
        }

        Ok((response, aardvark_entry))
    }
}

fn get_interface_name(name: Option<String>) -> NetavarkResult<String> {
    let name = match name {
        None => return Err(NetavarkError::msg(NO_BRIDGE_NAME_ERROR)),
        Some(n) => {
            if n.is_empty() {
                return Err(NetavarkError::msg(NO_BRIDGE_NAME_ERROR));
            }
            n
        }
    };
    Ok(name)
}

impl<'a> Bridge<'a> {
    /// Remove container-side resources: DHCP lease, routes, and veth.
    /// Returns `true` if the container veth/epair interface was deleted cleanly.
    fn netns_teardown(
        &self,
        netns: &mut Socket<NetlinkRoute, ContainerNs>,
        error_list: &mut NetavarkErrorList,
    ) -> bool {
        if let Err(err) = dhcp_teardown(&self.info, netns) {
            error_list.push(err);
        }

        match core_utils::create_route_list(&self.info.network.routes) {
            Ok(routes) => {
                for route in routes.iter() {
                    netns
                        .del_route(route)
                        .unwrap_or_else(|err| error_list.push(err))
                }
            }
            Err(err) => error_list.push(err),
        }

        match netns
            .del_link(LinkID::Name(
                self.info.per_network_opts.interface_name.to_string(),
            ))
            .wrap(format!(
                "failed to delete container veth {}",
                self.info.per_network_opts.interface_name
            )) {
            Ok(_) => true,
            Err(err) => {
                error_list.push(err);
                false
            }
        }
    }

    /// Remove host resources: bridge, sysctl config, and firewall rules.
    fn host_teardown(
        &self,
        host: &mut Socket<NetlinkRoute>,
        #[cfg_attr(target_os = "linux", allow(unused_variables))] need_orphan_sweep: bool,
        error_list: &mut NetavarkErrorList,
    ) {
        let mode = match parse_option(&self.info.network.options, OPTION_MODE)
            .and_then(|m: Option<String>| get_bridge_mode_from_string(m.as_deref()))
        {
            Ok(mode) => mode,
            Err(err) => {
                error_list.push(err);
                return;
            }
        };
        let bridge_name = match get_interface_name(self.info.network.network_interface.clone()) {
            Ok(name) => name,
            Err(err) => {
                error_list.push(err);
                return;
            }
        };

        // 1. Check if the bridge is empty and should be removed.
        // We capture the bridge index so we can delete it LATER.
        let mut bridge_index = None;
        let mut complete_teardown = match host
            .get_link(LinkID::Name(bridge_name.clone()))
            .wrap("failed to get bridge interface")
        {
            Ok(br) => {
                bridge_index = Some(br.header.index);
                #[cfg(not(target_os = "linux"))]
                if need_orphan_sweep {
                    self.destroy_orphaned_epairs(&bridge_name, error_list);
                }
                #[cfg(target_os = "linux")]
                let empty = host
                    .dump_links(&mut vec![LinkAttribute::Controller(br.header.index)])
                    .wrap("failed to get connected bridge interfaces")
                    .map(|links| links.is_empty());
                #[cfg(not(target_os = "linux"))]
                let empty = wrap!(
                    crate::network::freebsd::bridge_members(&bridge_name),
                    "failed to get connected bridge interfaces"
                )
                .map(|members| members.is_empty());
                match empty {
                    Ok(empty) => empty && matches!(mode, BridgeMode::Managed),
                    Err(err) => {
                        error_list.push(err);
                        false
                    }
                }
            }
            Err(err) => {
                #[cfg(target_os = "freebsd")]
                let missing_managed = matches!(mode, BridgeMode::Managed)
                    && matches!(
                        err.unwrap(),
                        NetavarkError::Netlink(e)
                            if matches!(-e.raw_code(), libc::ENODEV | libc::ENOENT)
                    );
                #[cfg(not(target_os = "freebsd"))]
                let missing_managed = false;
                error_list.push(err);
                missing_managed
            }
        };

        // 2. Tear down firewall & sysctl FIRST (while routes still exist)
        if mode == BridgeMode::Managed {
            if let Err(err) = self.teardown_firewall(&mut complete_teardown, bridge_name.clone()) {
                error_list.push(err);
            }

            #[cfg(not(target_os = "linux"))]
            if complete_teardown && bridge_index.is_some() {
                // Re-verify no concurrent setup attached a member to the bridge
                // after the initial check; fail safe (keep bridge) on ioctl error.
                if crate::network::freebsd::bridge_members(&bridge_name)
                    .map(|m| !m.is_empty())
                    .unwrap_or(true)
                {
                    complete_teardown = false;
                }
            }

            if complete_teardown {
                // delete sysctl file as well
                let path = sysctl::get_bridge_sysctl_d_path(&bridge_name);
                if let Err(e) = fs::remove_file(&path) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        error_list.push(NetavarkError::wrap(
                            format!("failed to remove {path}"),
                            e.into(),
                        ));
                    }
                }
            }
        } else {
            #[cfg(target_os = "freebsd")]
            if let Err(err) = self.teardown_unmanaged_dns_redirect() {
                error_list.push(err);
            }
        }

        // 3. Delete the bridge interface LAST
        if complete_teardown {
            if let Some(idx) = bridge_index {
                log::info!("removing bridge {bridge_name}");
                if let Err(err) = host
                    .del_link(LinkID::ID(idx))
                    .wrap(format!("failed to delete bridge {bridge_name}"))
                {
                    error_list.push(err);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn get_firewall_conf(
        &'a self,
        container_addresses: &Vec<IpNet>,
        nameservers: &'a Vec<IpAddr>,
        isolate: IsolateOption,
        bridge_name: String,
        outbound_addr4: Option<Ipv4Addr>,
        outbound_addr6: Option<Ipv6Addr>,
        snat_all: bool,
    ) -> NetavarkResult<(SetupNetwork, PortForwardConfig<'a>)> {
        let id_network_hash =
            CoreUtils::create_network_hash(&self.info.network.name, MAX_HASH_SIZE);
        let sn = SetupNetwork {
            subnets: self
                .info
                .network
                .subnets
                .as_ref()
                .map(|nets| nets.iter().map(|n| n.subnet).collect()),
            bridge_name,
            network_id: self.info.network.id.clone(),
            network_hash_name: id_network_hash.clone(),
            isolation: isolate,
            dns_port: self.info.dns_port,
            internal: self.info.network.internal,
            dns_enabled: self.info.network.dns_enabled,
            outbound_addr4,
            outbound_addr6,
        };

        let mut has_ipv4 = false;
        let mut has_ipv6 = false;
        let mut addr_v4: Option<IpAddr> = None;
        let mut addr_v6: Option<IpAddr> = None;
        let mut net_v4: Option<IpNet> = None;
        let mut net_v6: Option<IpNet> = None;
        for net in container_addresses {
            match net {
                IpNet::V4(v4) => {
                    if has_ipv4 {
                        continue;
                    }
                    addr_v4 = Some(IpAddr::V4(v4.addr()));
                    net_v4 = Some(IpNet::new(v4.network().into(), v4.prefix_len())?);
                    has_ipv4 = true;
                }
                IpNet::V6(v6) => {
                    if has_ipv6 {
                        continue;
                    }

                    addr_v6 = Some(IpAddr::V6(v6.addr()));
                    net_v6 = Some(IpNet::new(v6.network().into(), v6.prefix_len())?);
                    has_ipv6 = true;
                }
            }
        }
        let spf = PortForwardConfig {
            container_id: self.info.container_id.clone(),
            network_id: self.info.network.id.clone(),
            port_mappings: self.info.port_mappings,
            network_name: self.info.network.name.clone(),
            network_hash_name: id_network_hash,
            container_ip_v4: addr_v4,
            subnet_v4: net_v4,
            container_ip_v6: addr_v6,
            subnet_v6: net_v6,
            dns_port: self.info.dns_port,
            dns_server_ips: nameservers,
            internal: self.info.network.internal,
            snat_all,
        };
        Ok((sn, spf))
    }

    #[cfg(target_os = "freebsd")]
    fn first_container_ips(addrs: &[IpNet]) -> (Option<IpAddr>, Option<IpAddr>) {
        let mut addr_v4 = None;
        let mut addr_v6 = None;
        for net in addrs {
            match net {
                IpNet::V4(v4) if addr_v4.is_none() => addr_v4 = Some(IpAddr::V4(v4.addr())),
                IpNet::V6(v6) if addr_v6.is_none() => addr_v6 = Some(IpAddr::V6(v6.addr())),
                _ => {}
            }
        }
        (addr_v4, addr_v6)
    }

    #[cfg(target_os = "freebsd")]
    fn setup_unmanaged_dns_redirect(
        &self,
        container_addresses: &[IpNet],
        bind_addrs: &Vec<IpAddr>,
    ) -> NetavarkResult<()> {
        let id_network_hash =
            CoreUtils::create_network_hash(&self.info.network.name, MAX_HASH_SIZE);
        let (container_ip_v4, container_ip_v6) = Self::first_container_ips(container_addresses);
        let spf = PortForwardConfig {
            container_id: self.info.container_id.clone(),
            network_id: self.info.network.id.clone(),
            port_mappings: &None,
            network_name: self.info.network.name.clone(),
            network_hash_name: id_network_hash,
            container_ip_v4,
            subnet_v4: None,
            container_ip_v6,
            subnet_v6: None,
            dns_port: self.info.dns_port,
            dns_server_ips: bind_addrs,
            internal: true,
            snat_all: false,
        };
        if !self.info.rootless {
            crate::firewall::state::write_port_fw_config(
                self.info.config_dir,
                &self.info.network.id,
                self.info.container_id,
                self.info.firewall.driver_name(),
                &spf,
            )?;
        }
        self.info.firewall.setup_port_forward(spf)?;
        crate::firewall::pf::flush_stale_container_states(
            self.info.firewall.driver_name(),
            self.info.config_dir,
            container_ip_v4,
            container_ip_v6,
        );
        Ok(())
    }

    #[cfg(target_os = "freebsd")]
    fn teardown_unmanaged_dns_redirect(&self) -> NetavarkResult<()> {
        use crate::firewall::state::PortConfigLookup;

        let saved = if !self.info.rootless {
            match crate::firewall::state::take_port_fw_config(
                self.info.config_dir,
                &self.info.network.id,
                self.info.container_id,
            )? {
                PortConfigLookup::Found(cfg) => Some(*cfg),
                // Corrupt file was unlinked; fall through to flush `00-<hash>-<id>`.
                PortConfigLookup::Corrupt => None,
                // No unmanaged DNS redirect was installed (e.g. dns_port == 53 or --disable-dns).
                PortConfigLookup::Missing => return Ok(()),
            }
        } else if self.info.dns_port == 53 || !self.info.network.dns_enabled {
            return Ok(());
        } else {
            None
        };

        let id_network_hash =
            CoreUtils::create_network_hash(&self.info.network.name, MAX_HASH_SIZE);
        let (container_ip_v4, container_ip_v6) = if let Some(cfg) = &saved {
            (cfg.container_ip_v4, cfg.container_ip_v6)
        } else {
            let ipam_addrs;
            let addrs: &[IpNet] = match &self.data {
                Some(d) => &d.ipam.container_addresses,
                None => {
                    ipam_addrs = get_ipam_addresses(self.info.per_network_opts, self.info.network)
                        .map(|i| i.container_addresses)
                        .unwrap_or_default();
                    &ipam_addrs
                }
            };
            Self::first_container_ips(addrs)
        };
        let empty = Vec::new();
        let spf = PortForwardConfig {
            container_id: self.info.container_id.clone(),
            network_id: self.info.network.id.clone(),
            port_mappings: &None,
            network_name: self.info.network.name.clone(),
            network_hash_name: id_network_hash,
            container_ip_v4,
            subnet_v4: None,
            container_ip_v6,
            subnet_v6: None,
            dns_port: self.info.dns_port,
            dns_server_ips: &empty,
            internal: true,
            snat_all: false,
        };
        self.info
            .firewall
            .teardown_port_forward(TeardownPortForward {
                config: spf,
                complete_teardown: false,
            })
    }

    #[cfg(not(target_os = "linux"))]
    fn destroy_orphaned_epairs(&self, bridge_name: &str, error_list: &mut NetavarkErrorList) {
        let host_ifname = match parse_option::<String>(
            &self.info.per_network_opts.options,
            OPTION_HOST_INTERFACE_NAME,
        ) {
            Ok(name) => name,
            Err(err) => {
                error_list.push(err);
                None
            }
        };
        if self.info.container_id.is_empty() && host_ifname.is_none() {
            return;
        }
        let target_descr = (!self.info.container_id.is_empty()).then(|| {
            epair_description(
                self.info.container_id,
                &self.info.per_network_opts.interface_name,
            )
        });
        let members = match crate::network::freebsd::bridge_members(bridge_name) {
            Ok(members) => members,
            Err(err) => {
                error_list.push(NetavarkError::wrap(
                    format!("list bridge {bridge_name} members"),
                    err.into(),
                ));
                return;
            }
        };
        for member in members {
            let descr_match = target_descr.as_deref().is_some_and(|want| {
                crate::network::freebsd::interface_description(&member)
                    .map(|descr| descr == want)
                    .unwrap_or(false)
            });
            let name_match = host_ifname.as_deref() == Some(member.as_str());
            if !descr_match && !name_match {
                continue;
            }
            debug!(
                "destroying orphaned host epair {member} for container {}",
                self.info.container_id
            );
            if let Err(err) = crate::network::freebsd::destroy_interface(&member) {
                if !matches!(err.raw_os_error(), Some(libc::ENXIO) | Some(libc::ENOENT)) {
                    error_list.push(NetavarkError::wrap(
                        format!("destroy orphaned host epair {member}"),
                        err.into(),
                    ));
                }
            }
        }
    }

    fn setup_firewall(&self, data: &InternalData) -> NetavarkResult<()> {
        #[cfg(target_os = "freebsd")]
        let empty_nameservers = Vec::new();
        #[cfg(target_os = "freebsd")]
        let fw_nameservers = if self.info.network.dns_enabled {
            &data.ipam.nameservers
        } else {
            &empty_nameservers
        };
        #[cfg(not(target_os = "freebsd"))]
        let fw_nameservers = &data.ipam.nameservers;

        let (sn, spf) = self.get_firewall_conf(
            &data.ipam.container_addresses,
            fw_nameservers,
            data.isolate,
            data.bridge_interface_name.clone(),
            data.outbound_addr4,
            data.outbound_addr6,
            self.info.multi_network || data.no_default_route,
        )?;

        if !self.info.rootless {
            write_fw_config(
                self.info.config_dir,
                &self.info.network.id,
                self.info.container_id,
                self.info.firewall.driver_name(),
                &sn,
                &spf,
            )?;
        }

        self.info.firewall.setup_network(sn)?;

        #[cfg(target_os = "linux")]
        let port_mappings = spf.port_mappings;
        #[cfg(target_os = "linux")]
        let container_ip_v4 = spf.container_ip_v4;
        #[cfg(target_os = "linux")]
        let container_ip_v6 = spf.container_ip_v6;
        #[cfg(target_os = "freebsd")]
        let freebsd_ips = (spf.container_ip_v4, spf.container_ip_v6);

        self.info.firewall.setup_port_forward(spf)?;

        #[cfg(target_os = "linux")]
        if let Some(port_mappings) = port_mappings {
            // Flush stale UDP conntrack entries to prevent dropped packets.
            // See the function's doc comment for more details.
            flush_udp_conntrack(port_mappings, container_ip_v4, container_ip_v6)?;
        }
        #[cfg(target_os = "freebsd")]
        if !self.info.network.internal {
            crate::firewall::pf::flush_stale_container_states(
                self.info.firewall.driver_name(),
                self.info.config_dir,
                freebsd_ips.0,
                freebsd_ips.1,
            );
        }

        Ok(())
    }

    fn teardown_firewall(
        &self,
        complete_teardown: &mut bool,
        bridge_name: String,
    ) -> NetavarkResult<()> {
        // we have to allocate the vecoros here in the top level to avoid
        // "borrow later used" problems
        let (container_addresses, nameservers);

        let (container_addresses_ref, nameservers_ref, isolate, outbound_addr4, outbound_addr6) =
            match &self.data {
                Some(d) => (
                    &d.ipam.container_addresses,
                    &d.ipam.nameservers,
                    d.isolate,
                    d.outbound_addr4,
                    d.outbound_addr6,
                ),
                None => {
                    let isolate =
                        get_isolate_option(&self.info.network.options).unwrap_or_else(|e| {
                            // just log we still try to do as much as possible for cleanup
                            error!("failed to parse {OPTION_ISOLATE} option: {e}");
                            IsolateOption::Never
                        });

                    // Parse outbound addresses for teardown case
                    let outbound_addr4 =
                        parse_option::<Ipv4Addr>(&self.info.network.options, OPTION_OUTBOUND_ADDR4)
                            .unwrap_or_else(|e| {
                                error!("failed to parse {OPTION_OUTBOUND_ADDR4} option: {e}");
                                None
                            });
                    let outbound_addr6 =
                        parse_option::<Ipv6Addr>(&self.info.network.options, OPTION_OUTBOUND_ADDR6)
                            .unwrap_or_else(|e| {
                                error!("failed to parse {OPTION_OUTBOUND_ADDR6} option: {e}");
                                None
                            });

                    (container_addresses, nameservers) =
                        match get_ipam_addresses(self.info.per_network_opts, self.info.network) {
                            Ok(i) => (i.container_addresses, i.nameservers),
                            Err(e) => {
                                // just log we still try to do as much as possible for cleanup
                                error!("failed to parse ipam options: {e}");
                                (Vec::new(), Vec::new())
                            }
                        };
                    (
                        &container_addresses,
                        &nameservers,
                        isolate,
                        outbound_addr4,
                        outbound_addr6,
                    )
                }
            };

        #[cfg(target_os = "freebsd")]
        let empty_nameservers = Vec::new();
        #[cfg(target_os = "freebsd")]
        let fw_nameservers = if self.info.network.dns_enabled {
            nameservers_ref
        } else {
            &empty_nameservers
        };
        #[cfg(not(target_os = "freebsd"))]
        let fw_nameservers = nameservers_ref;

        let (sn, spf) = self.get_firewall_conf(
            container_addresses_ref,
            fw_nameservers,
            isolate,
            bridge_name,
            outbound_addr4,
            outbound_addr6,
            false,
        )?;

        let effective_complete = if !self.info.rootless {
            // IMPORTANT: This must happen before we actually teardown rules.
            #[cfg(target_os = "freebsd")]
            {
                let idle = crate::firewall::state::remove_fw_config_if_idle(
                    self.info.config_dir,
                    &self.info.network.id,
                    self.info.container_id,
                    *complete_teardown,
                )?;
                *complete_teardown = idle;
                idle
            }
            #[cfg(not(target_os = "freebsd"))]
            {
                remove_fw_config(
                    self.info.config_dir,
                    &self.info.network.id,
                    self.info.container_id,
                    *complete_teardown,
                )?;
                *complete_teardown
            }
        } else {
            *complete_teardown
        };

        let tn = TearDownNetwork {
            config: sn,
            complete_teardown: effective_complete,
        };

        #[cfg(not(target_os = "freebsd"))]
        if effective_complete {
            // FIXME store error and continue
            self.info.firewall.teardown_network(tn)?;
        }
        #[cfg(target_os = "freebsd")]
        let net_err = if effective_complete {
            self.info.firewall.teardown_network(tn).err()
        } else {
            None
        };

        let tpf = TeardownPortForward {
            config: spf,
            complete_teardown: effective_complete,
        };

        #[cfg(target_os = "linux")]
        let port_mappings = tpf.config.port_mappings;
        #[cfg(target_os = "linux")]
        let container_ip_v4 = tpf.config.container_ip_v4;
        #[cfg(target_os = "linux")]
        let container_ip_v6 = tpf.config.container_ip_v6;

        #[cfg(not(target_os = "freebsd"))]
        self.info.firewall.teardown_port_forward(tpf)?;
        #[cfg(target_os = "freebsd")]
        {
            let pf_res = self.info.firewall.teardown_port_forward(tpf);
            match (net_err, pf_res) {
                (Some(e1), Err(e2)) => {
                    let mut list = NetavarkErrorList::new();
                    list.push(e1);
                    list.push(e2);
                    return Err(NetavarkError::List(list));
                }
                (Some(e1), Ok(())) => return Err(e1),
                (None, Err(e2)) => return Err(e2),
                (None, Ok(())) => {}
            }
        }

        #[cfg(target_os = "linux")]
        if let Some(port_mappings) = port_mappings {
            // Flush stale UDP conntrack entries to prevent dropped packets.
            // See the function's doc comment for more details.
            flush_udp_conntrack(port_mappings, container_ip_v4, container_ip_v6)?;
        }

        Ok(())
    }
}

// sysctl forward
#[cfg(target_os = "linux")]
const IPV4_FORWARD: &str = "net/ipv4/ip_forward";
#[cfg(target_os = "linux")]
const IPV6_FORWARD: &str = "net/ipv6/conf/all/forwarding";

/// returns the container veth mac address
#[allow(clippy::too_many_arguments)]
fn create_interfaces(
    host: &mut Socket<NetlinkRoute>,
    netns: &mut Socket<NetlinkRoute, ContainerNs>,
    data: &InternalData,
    internal: bool,
    rootless: bool,
    hostns_fd: NetnsRef<'_>,
    netns_fd: NetnsRef<'_>,
    container_id: &str,
) -> NetavarkResult<CreateInterfacesResult> {
    let mut sysctl_writer = None;
    let mut created_bridge = false;
    let (bridge_index, mtu, mac) = match host
        .get_link(LinkID::Name(data.bridge_interface_name.to_string()))
    {
        Ok(bridge) => {
            let (bridge_index, mtu) = validate_bridge_link(
                bridge,
                data.vlan.is_some(),
                host,
                &data.bridge_interface_name,
            )?;
            (
                bridge_index,
                if data.mtu == 0 { mtu } else { data.mtu },
                None,
            )
        }
        Err(err) => match err.unwrap() {
            NetavarkError::Netlink(e) => {
                if -e.raw_code() != libc::ENODEV {
                    // if bridge does not exists we will create it below,
                    // for all other errors we want to return the error
                    return Err(err).wrap("get bridge interface");
                }

                if let BridgeMode::Unmanaged = data.mode {
                    return Err(err)
                        .wrap("in unmanaged mode, the bridge must already exist on the host");
                }

                // Create sysctl writer, when using systemd and running as root it is possible that the
                // global configured sysctl.d config conflict with the values we write. In such cases
                // systemd-sysctl might overright the value causing hard to find errors:
                // https://issues.redhat.com/browse/RHEL-89477
                // This writer is used to generate a matching sysctl.d config file for our values so
                // systemd-sysctl is aware of them.
                #[cfg(target_os = "linux")]
                let path = if is_using_systemd() && !rootless {
                    let _ = fs::create_dir("/run/sysctl.d");
                    Some(sysctl::get_bridge_sysctl_d_path(
                        &data.bridge_interface_name,
                    ))
                } else {
                    None
                };

                #[cfg(target_os = "linux")]
                let mut sysctls = Vec::with_capacity(6);

                // if internal block routing on the bridge otherwise enable routing globally
                #[cfg(target_os = "linux")]
                if internal {
                    sysctls.push((
                        format!("net/ipv4/conf/{}/forwarding", data.bridge_interface_name),
                        "0",
                    ));
                    if data.ipam.ipv6_enabled {
                        sysctls.push((
                            format!("net/ipv6/conf/{}/forwarding", data.bridge_interface_name),
                            "0",
                        ));
                    }
                } else {
                    sysctls.push((IPV4_FORWARD.to_string(), "1"));
                    if data.ipam.ipv6_enabled {
                        sysctls.push((IPV6_FORWARD.to_string(), "1"));
                    }
                    sysctls.push((
                        format!(
                            "net/ipv4/conf/{}/route_localnet",
                            data.bridge_interface_name
                        ),
                        "1",
                    ));
                }

                #[cfg(target_os = "linux")]
                if data.ipam.ipv6_enabled {
                    // Disable duplicate address detection if ipv6 enabled
                    // Do not accept Router Advertisements if ipv6 is enabled
                    let br_accept_dad =
                        format!("net/ipv6/conf/{}/accept_dad", data.bridge_interface_name);
                    let br_accept_ra =
                        format!("net/ipv6/conf/{}/accept_ra", data.bridge_interface_name);
                    sysctls.push((br_accept_dad, "0"));
                    sysctls.push((br_accept_ra, "0"));
                }

                // Disable strict reverse path search validation. On RHEL it is set to strict mode
                // which breaks port forwarding when multiple networks are attached as the package
                // may be routed over a different interface on the reverse path.
                // As documented for the sysctl for complicated or asymmetric routing loose mode (2)
                // is recommended.
                #[cfg(target_os = "linux")]
                let br_rp_filter =
                    format!("net/ipv4/conf/{}/rp_filter", data.bridge_interface_name);
                #[cfg(target_os = "linux")]
                sysctls.push((br_rp_filter, "2"));

                // Only the Linux sysctl.d writer cares about rootless.
                #[cfg(not(target_os = "linux"))]
                let _ = rootless;
                #[cfg(not(target_os = "linux"))]
                let path: Option<String> = None;
                #[cfg(not(target_os = "linux"))]
                let sysctls = freebsd_bridge_sysctls(internal, data.ipam.ipv6_enabled);

                // writer must be create before the bridge is created
                let sw = sysctl::SysctlDWriter::new(path, sysctls);

                let mut create_link_opts = CreateLinkOptions::new(
                    data.bridge_interface_name.to_string(),
                    InfoKind::Bridge,
                );

                let mut table = None;
                if let Some(vrf_name) = &data.vrf {
                    let (vrf_id, vrf_table) =
                        match host.get_link(LinkID::Name(vrf_name.to_string())) {
                            Ok(vrf) => validate_vrf_link(vrf, vrf_name)?,
                            Err(err) => return Err(err).wrap("get vrf to set up bridge interface"),
                        };
                    create_link_opts.primary_index = vrf_id;
                    table = vrf_table;
                }

                let mut mtu = data.mtu;
                if mtu == 0 {
                    // if we have a default route, use its mtu as default
                    if let Ok(link) = get_default_route_interface(host, table) {
                        match core_utils::get_mtu_from_iface_attributes(&link.attributes) {
                            Ok(iface_mtu) => {
                                debug!("Using mtu {iface_mtu} from default route interface for the network");
                                mtu = iface_mtu;
                            },
                            Err(e) => log::warn!(
                                "failed to get mtu for default interface {}: {e}, using kernel default", link.header.index
                            ),
                        }
                    }
                }
                // FreeBSD's if_bridge requires member interfaces to match the
                // bridge MTU, so create the bridge with the resolved MTU.
                #[cfg(target_os = "freebsd")]
                {
                    create_link_opts.mtu = mtu;
                }
                #[cfg(not(target_os = "freebsd"))]
                {
                    create_link_opts.mtu = data.mtu;
                }

                if data.vlan.is_some() {
                    create_link_opts.info_data =
                        Some(InfoData::Bridge(vec![InfoBridge::VlanFiltering(true)]));
                }

                host.create_link(create_link_opts).wrap("create bridge")?;
                created_bridge = true;

                let bridge_res = (|| -> NetavarkResult<(u32, u32, Option<Vec<u8>>)> {
                    // Note sysctls must be written after the bridge is created
                    sw.write_sysctls()?;

                    #[cfg(not(target_os = "linux"))]
                    if data.ipam.ipv6_enabled {
                        wrap!(
                            crate::network::freebsd::configure_ipv6_nd(
                                &data.bridge_interface_name,
                                true,
                                true,
                            ),
                            format!(
                                "configure ipv6 nd flags on bridge {}",
                                data.bridge_interface_name
                            )
                        )?;
                    }

                    let link = host
                        .get_link(LinkID::Name(data.bridge_interface_name.to_string()))
                        .wrap("get bridge interface")?;

                    let mut mac = None;
                    for nla in link.attributes.into_iter() {
                        if let LinkAttribute::Address(addr) = nla {
                            mac = Some(addr);
                            break;
                        }
                    }
                    if mac.is_none() {
                        return Err(NetavarkError::msg(
                            "failed to get the mac address from the bridge interface",
                        ));
                    }

                    for addr in &data.ipam.gateway_addresses {
                        host.add_addr(link.header.index, addr)
                            .wrap("add ip addr to bridge")?;
                    }

                    host.set_up(LinkID::ID(link.header.index))
                        .wrap("set bridge up")?;

                    Ok((link.header.index, mtu, mac))
                })();
                match bridge_res {
                    Ok(tuple) => {
                        sysctl_writer = Some(sw);
                        tuple
                    }
                    Err(err) => {
                        let _ = host.del_link(LinkID::Name(data.bridge_interface_name.to_string()));
                        return Err(err);
                    }
                }
            }
            _ => return Err(err),
        },
    };

    let mac = match create_veth_pair(
        host,
        netns,
        data,
        bridge_index,
        mac,
        internal,
        hostns_fd,
        netns_fd,
        mtu,
        container_id,
    ) {
        Ok(mac) => mac,
        Err(err) => {
            if created_bridge {
                let _ = host.del_link(LinkID::ID(bridge_index));
            }
            return Err(err);
        }
    };
    Ok(CreateInterfacesResult {
        mac_address: mac,
        sysctl_writer,
        bridge_index,
    })
}

/// return the container veth mac address
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn create_veth_pair<'fd>(
    host: &mut Socket<NetlinkRoute>,
    netns: &mut Socket<NetlinkRoute, ContainerNs>,
    data: &InternalData,
    primary_index: u32,
    bridge_mac: Option<Vec<u8>>,
    internal: bool,
    hostns_fd: NetnsRef<'fd>,
    netns_fd: NetnsRef<'fd>,
    mtu: u32,
    _container_id: &str,
) -> NetavarkResult<String> {
    let mut peer_opts =
        CreateLinkOptions::new(data.container_interface_name.to_string(), InfoKind::Veth);
    peer_opts.mac = data.mac_address.clone().unwrap_or_default();
    peer_opts.mtu = mtu;
    peer_opts.netns = Some(netns_fd);

    let mut peer = LinkMessage::default();
    parse_create_link_options(&mut peer, peer_opts);

    let mut host_veth = CreateLinkOptions::new(data.host_interface_name.clone(), InfoKind::Veth);
    host_veth.mtu = mtu;
    host_veth.primary_index = primary_index;
    host_veth.info_data = Some(InfoData::Veth(InfoVeth::Peer(peer)));

    host.create_link(host_veth).map_err(|err| match err {
        NetavarkError::Netlink(ref e) if -e.raw_code() == libc::EEXIST => NetavarkError::wrap(
            if data.host_interface_name.is_empty() {
                format!(
                    "create veth pair: interface {} already exists on container namespace",
                    data.container_interface_name
                )
            } else {
                format!(
                    "create veth pair: interface {} already exists on container namespace or {} exists on host namespace",
                    data.container_interface_name, data.host_interface_name,
                )
            },
            err,
        ),
        _ => NetavarkError::wrap("create veth pair", err),
    })?;

    let veth = netns
        .get_link(LinkID::Name(data.container_interface_name.to_string()))
        .wrap("get container veth")?;

    let mut mac = String::from("");
    let mut host_link = 0;

    for nla in veth.attributes.into_iter() {
        if let LinkAttribute::Address(ref addr) = nla {
            mac = CoreUtils::encode_address_to_hex(addr);
        }
        if let LinkAttribute::Link(link) = nla {
            host_link = link;
        }
    }

    if mac.is_empty() {
        return Err(NetavarkError::Message(
            "failed to get the mac address from the container veth interface".to_string(),
        ));
    }

    if let Some(vid) = data.vlan {
        host.set_vlan_id(
            host_link,
            vid,
            BridgeVlanInfoFlags::Pvid | BridgeVlanInfoFlags::Untagged,
        )?;
    }

    if let BridgeMode::Managed = data.mode {
        exec_netns!(hostns_fd, netns_fd, {
            disable_ipv6_autoconf(&data.container_interface_name)?;
            if data.ipam.ipv6_enabled {
                //  Disable dad inside the container too
                let disable_dad_in_container =
                    format!("net/ipv6/conf/{}/accept_dad", data.container_interface_name);
                sysctl::apply_sysctl_value(disable_dad_in_container, "0")?;
            }
            let enable_arp_notify =
                format!("net/ipv4/conf/{}/arp_notify", data.container_interface_name);
            sysctl::apply_sysctl_value(enable_arp_notify, "1")?;

            // disable strict reverse path search validation
            let rp_filter = format!("net/ipv4/conf/{}/rp_filter", data.container_interface_name);
            sysctl::apply_sysctl_value(rp_filter, "2")?;
            Ok::<(), NetavarkError>(())
        })?;

        if data.ipam.ipv6_enabled {
            let host_veth = host.get_link(LinkID::ID(host_link))?;

            for nla in host_veth.attributes.into_iter() {
                if let LinkAttribute::IfName(name) = nla {
                    //  Disable dad inside on the host too
                    let disable_dad_in_container = format!("net/ipv6/conf/{name}/accept_dad");
                    sysctl::apply_sysctl_value(disable_dad_in_container, "0")?;
                    break;
                }
            }
        }
    }

    host.set_up(LinkID::ID(host_link))
        .wrap("failed to set host veth up")?;

    // Ok this is extremely strange, by default the kernel will always choose the mac address with the
    // lowest value from all connected interfaces for the bridge. This means as our veth interfaces are
    // added and removed the bridge mac can change randomly which causes problems with ARP. This causes
    // package loss until the old incorrect ARP entry is updated with the new bridge mac which for some
    // reason can take a very long time, we noticed delays up to 100s.
    // This here forces a static mac because we explicitly requested one even though we still just only
    // set the same autogenerated one. Not that this must happen after the first veth interface is
    // connected otherwise no connectivity is possible at all and I have no idea why but CNI does it
    // also in the same way.
    if let Some(m) = bridge_mac {
        host.set_mac_address(LinkID::ID(primary_index), m)
            .wrap("set static mac on bridge")?;
    }

    for addr in &data.ipam.container_addresses {
        netns
            .add_addr(veth.header.index, addr)
            .wrap("add ip addr to container veth")?;
    }

    netns
        .set_up(LinkID::ID(veth.header.index))
        .wrap("set container veth up")?;

    if !internal && !data.no_default_route {
        core_utils::add_default_routes(netns, &data.ipam.gateway_addresses, data.metric)?;
    }

    // add static routes
    for route in data.ipam.routes.iter() {
        netns.add_route(route)?
    }

    Ok(mac)
}

/// A random unicast, locally administered MAC, as Linux gives a new veth.
#[cfg(not(target_os = "linux"))]
fn random_mac() -> Vec<u8> {
    let mut mac: [u8; 6] = rand::random();
    mac[0] = (mac[0] & 0xfe) | 0x02;
    mac.to_vec()
}

#[cfg(not(target_os = "linux"))]
fn epair_description(container_id: &str, container_ifname: &str) -> String {
    format!("netavark:{container_id}:{container_ifname}")
}

/// FreeBSD: an epair. Its "a" end joins the bridge, its "b" end is moved
/// into the jail and renamed there. Returns the container side's mac.
#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn create_veth_pair<'fd>(
    host: &mut Socket<NetlinkRoute>,
    netns: &mut Socket<NetlinkRoute, ContainerNs>,
    data: &InternalData,
    primary_index: u32,
    bridge_mac: Option<Vec<u8>>,
    internal: bool,
    _hostns_fd: NetnsRef<'fd>,
    netns_fd: NetnsRef<'fd>,
    mtu: u32,
    container_id: &str,
) -> NetavarkResult<String> {
    use crate::network::freebsd;

    let a = wrap!(freebsd::create_interface("epair"), "create epair")?;
    let b = format!("{}b", &a[..a.len() - 1]);
    let mut host_name = a.clone();

    let result = (|| -> NetavarkResult<String> {
        if !data.host_interface_name.is_empty() {
            wrap!(
                freebsd::rename_interface(&a, &data.host_interface_name),
                format!("rename {a} to {}", data.host_interface_name)
            )?;
            host_name = data.host_interface_name.clone();
        }
        if !container_id.is_empty() {
            let descr = epair_description(container_id, &data.container_interface_name);
            wrap!(
                freebsd::set_description(&host_name, &descr),
                format!("set description on {host_name}")
            )?;
        }
        if mtu != 0 {
            host.set_mtu(LinkID::Name(host_name.clone()), mtu)
                .wrap("set host epair mtu")?;
            host.set_mtu(LinkID::Name(b.clone()), mtu)
                .wrap("set container epair mtu")?;
        }
        // FreeBSD derives an epair's MAC from the host id and the
        // interface name, and names are reused, so every container that
        // gets epairNb would get the same MAC. Linux gives each veth a
        // random one; do the same unless a static MAC was asked for.
        // FreeBSD also accepts an all-zero or multicast MAC, which the
        // Linux kernel refuses with EADDRNOTAVAIL; refuse it the same way.
        let mac = match &data.mac_address {
            Some(mac) if mac.iter().all(|b| *b == 0) || mac.first().is_some_and(|b| b & 1 == 1) => {
                return Err(NetavarkError::msg(format!(
                    "set container epair mac {}: Cannot assign requested address",
                    CoreUtils::encode_address_to_hex(mac)
                )));
            }
            Some(mac) => mac.clone(),
            None => random_mac(),
        };
        host.set_mac_address(LinkID::Name(b.clone()), mac)
            .wrap("set container epair mac")?;
        wrap!(
            freebsd::move_to_jail(&b, netns_fd.jid()),
            format!("move {b} into the jail")
        )?;
        let (from, to) = (b.clone(), data.container_interface_name.clone());
        let managed = matches!(data.mode, BridgeMode::Managed);
        let ipv6_enabled = data.ipam.ipv6_enabled;
        netns_fd.run(move || {
            wrap!(
                freebsd::rename_interface(&from, &to),
                format!("rename {from} to {to} in the jail")
            )?;
            if managed {
                wrap!(
                    freebsd::configure_ipv6_nd(&to, ipv6_enabled, true),
                    format!("configure ipv6 nd flags on {to} in the jail")
                )?;
            }
            Ok(())
        })?;
        if managed && ipv6_enabled {
            wrap!(
                freebsd::configure_ipv6_nd(&host_name, true, true),
                format!("configure ipv6 nd flags on {host_name}")
            )?;
        }
        wrap!(
            freebsd::bridge_add_member(&data.bridge_interface_name, &host_name),
            format!("add {host_name} to bridge {}", data.bridge_interface_name)
        )?;
        if let Some(vid) = data.vlan {
            wrap!(
                freebsd::bridge_set_pvid(&data.bridge_interface_name, &host_name, vid),
                format!(
                    "set untagged vlan {vid} on {host_name} in bridge {}",
                    data.bridge_interface_name
                )
            )?;
        }

        let veth = netns
            .get_link(LinkID::Name(data.container_interface_name.to_string()))
            .wrap("get container epair")?;

        let mut mac = String::from("");
        for nla in veth.attributes.into_iter() {
            if let LinkAttribute::Address(ref addr) = nla {
                mac = CoreUtils::encode_address_to_hex(addr);
            }
        }
        if mac.is_empty() {
            return Err(NetavarkError::Message(
                "failed to get the mac address from the container epair interface".to_string(),
            ));
        }

        let host_link = host
            .get_link(LinkID::Name(host_name.clone()))
            .wrap("get host epair")?
            .header
            .index;
        host.set_up(LinkID::ID(host_link))
            .wrap("failed to set host epair up")?;

        // See the Linux version: pin the bridge mac so it does not follow
        // whichever member has the lowest one.
        if let Some(m) = bridge_mac {
            host.set_mac_address(LinkID::ID(primary_index), m)
                .wrap("set static mac on bridge")?;
        }

        for addr in &data.ipam.container_addresses {
            netns
                .add_addr(veth.header.index, addr)
                .wrap("add ip addr to container epair")?;
        }

        netns
            .set_up(LinkID::ID(veth.header.index))
            .wrap("set container epair up")?;

        if !internal && !data.no_default_route {
            core_utils::add_default_routes(netns, &data.ipam.gateway_addresses, data.metric)?;
        }

        for route in data.ipam.routes.iter() {
            netns.add_route(route)?
        }

        Ok(mac)
    })();
    match result {
        Ok(mac) => Ok(mac),
        Err(e) => {
            let _ = freebsd::destroy_interface(&host_name);
            Err(NetavarkError::wrap("create epair", e))
        }
    }
}

/// Forwarding is global on FreeBSD, and an internal network is kept from
/// routing by its firewall rules rather than a per-interface knob.
#[cfg(not(target_os = "linux"))]
fn freebsd_bridge_sysctls(internal: bool, ipv6: bool) -> Vec<(String, &'static str)> {
    let mut sysctls = Vec::with_capacity(2);
    if !internal {
        sysctls.push(("net.inet.ip.forwarding".to_string(), "1"));
        if ipv6 {
            sysctls.push(("net.inet6.ip6.forwarding".to_string(), "1"));
        }
    }
    sysctls
}

/// Make sure the LinkMessage is of type bridge and if vlan is set also checks
/// that the bridge has vlan_filtering enabled and if not enables it. Returns
/// the link id or errors when the link is not a bridge.
fn validate_bridge_link(
    msg: LinkMessage,
    vlan: bool,
    netlink: &mut Socket<NetlinkRoute>,
    br_name: &str,
) -> NetavarkResult<(u32, u32)> {
    let mut mtu: u32 = 0;
    let mut header_index: u32 = 0;
    for nla in msg.attributes.iter() {
        if let LinkAttribute::Mtu(m) = nla {
            mtu = *m;
        }
        if let LinkAttribute::LinkInfo(info) = nla {
            // when vlan is requested also check the VlanFiltering attribute
            #[cfg(target_os = "linux")]
            if vlan {
                for inf in info.iter() {
                    if let LinkInfo::Data(data) = inf {
                        match data {
                            InfoData::Bridge(vec) => {
                                // set the return value here based on the VlanFiltering state
                                let vlan_enabled = vec
                                    .iter()
                                    .find_map(|a| {
                                        if let InfoBridge::VlanFiltering(on) = a {
                                            Some(*on)
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or(false);
                                if !vlan_enabled {
                                    // vlan filtering not enabled, enable it now
                                    netlink.set_vlan_filtering(msg.header.index, true)?;
                                }
                            }
                            _ => {
                                return Err(NetavarkError::Message(format!(
                                    "bridge interface {br_name} doesn't contain any bridge data",
                                )))
                            }
                        }
                        break;
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = (vlan, &netlink);

            for inf in info.iter() {
                if let LinkInfo::Kind(kind) = inf {
                    if *kind == InfoKind::Bridge {
                        header_index = msg.header.index;
                        break;
                    } else {
                        return Err(NetavarkError::Message(format!(
                            "bridge interface {br_name} already exists but is a {kind:?} interface"
                        )));
                    }
                }
            }
        }
    }

    if header_index != 0 {
        #[cfg(target_os = "freebsd")]
        {
            if vlan {
                let has_vf = wrap!(
                    crate::network::freebsd::bridge_has_vlanfilter(br_name),
                    format!("check vlanfilter on bridge {br_name}")
                )?;
                if !has_vf {
                    return Err(NetavarkError::msg(format!(
                        "bridge {br_name} does not have vlanfilter enabled (run: ifconfig {br_name} vlanfilter)"
                    )));
                }
            } else {
                let needs_vlan = wrap!(
                    crate::network::freebsd::bridge_requires_explicit_vlan(br_name),
                    format!("check vlanfilter on bridge {br_name}")
                )?;
                if needs_vlan {
                    return Err(NetavarkError::msg(format!(
                        "bridge {br_name} has vlanfilter enabled; specify a PVID with -o vlan=<1-4094>"
                    )));
                }
            }
        }
        return Ok((header_index, mtu));
    }

    Err(NetavarkError::Message(format!(
        "could not determine namespace link kind for bridge {br_name}"
    )))
}

/// make sure the LinkMessage is the kind VRF
/// Returns the interface id and the table id if found.
fn validate_vrf_link(msg: LinkMessage, vrf_name: &str) -> NetavarkResult<(u32, Option<u32>)> {
    let mut id = None;
    let mut table = None;
    for nla in msg.attributes.iter() {
        if let LinkAttribute::LinkInfo(info) = nla {
            for inf in info.iter() {
                if let LinkInfo::Kind(kind) = inf {
                    if *kind == InfoKind::Vrf {
                        id = Some(msg.header.index);
                    } else {
                        return Err(NetavarkError::Message(format!(
                            "vrf {vrf_name} already exists but is a {kind:?} interface"
                        )));
                    }
                }

                if let LinkInfo::Data(InfoData::Vrf(info_vrf)) = inf {
                    for vrf in info_vrf {
                        if let InfoVrf::TableId(id) = vrf {
                            debug!("Using routing table {id} from vrf {vrf_name} for default route lookup");
                            table = Some(*id);
                        }
                    }
                }
            }
        }
    }

    if let Some(id) = id {
        return Ok((id, table));
    }

    Err(NetavarkError::Message(format!(
        "could not determine namespace link kind for vrf {vrf_name}"
    )))
}

fn get_isolate_option(opts: &Option<HashMap<String, String>>) -> NetavarkResult<IsolateOption> {
    let isolate: String = match parse_option(opts, OPTION_ISOLATE)? {
        Some(i) => i,
        // if no option default to strict isolation
        None => return Ok(IsolateOption::Strict),
    };
    // return isolate option value "false" if unknown value or no value passed
    Ok(match isolate.as_str() {
        ISOLATE_OPTION_STRICT => IsolateOption::Strict,
        ISOLATE_OPTION_TRUE => IsolateOption::Normal,
        ISOLATE_OPTION_FALSE => IsolateOption::Never,
        _ => {
            return Err(NetavarkError::msg(format!(
                "invalid isolate option \"{isolate}\""
            )))
        }
    })
}

fn get_bridge_mode_from_string(mode: Option<&str>) -> NetavarkResult<BridgeMode> {
    match mode {
        // default to l3 when unset
        None | Some("") | Some("managed") => Ok(BridgeMode::Managed),
        Some("unmanaged") => Ok(BridgeMode::Unmanaged),
        Some(name) => Err(NetavarkError::msg(format!(
            "invalid bridge mode \"{name}\""
        ))),
    }
}

fn maybe_add_alias<'a>(names: &mut Vec<SafeString<'a>>, name: &'a str) {
    match name.try_into() {
        Ok(name) => names.push(name),
        Err(err) => log::warn!("invalid network alias {name:?}: {err}, ignoring this name"),
    }
}

pub fn parse_bridge_opts(
    opts: &Option<HashMap<String, String>>,
    strict: bool,
) -> NetavarkResult<BridgeOptions> {
    if strict {
        if let Some(invalid_key) = opts
            .as_ref()
            .and_then(|m| m.keys().find(|k| !VALID_BRIDGE_OPTS.contains(&k.as_str())))
        {
            return Err(NetavarkError::msg(format!(
                "unsupported bridge network option: {}",
                invalid_key
            )));
        }
    }
    let mode = parse_option(opts, OPTION_MODE)?;
    let mtu = parse_option(opts, OPTION_MTU)?;
    let isolate: IsolateOption = get_isolate_option(opts)?;
    let metric = parse_option(opts, OPTION_METRIC)?;
    let no_default_route = parse_option(opts, OPTION_NO_DEFAULT_ROUTE)?;
    let vrf = parse_option(opts, OPTION_VRF)?;
    let vlan = parse_option(opts, OPTION_VLAN)?;
    if vlan.is_some() && vlan.unwrap() > 4094 {
        return Err(NetavarkError::msg(
            "vlan must be between 0 and 4094".to_string(),
        ));
    }
    Ok(BridgeOptions {
        mode,
        mtu,
        isolate,
        metric,
        no_default_route,
        vrf,
        vlan,
    })
}

pub struct BridgeOptions {
    pub mode: Option<String>,
    pub mtu: Option<u32>,
    pub isolate: IsolateOption,
    pub metric: Option<u32>,
    pub no_default_route: Option<bool>,
    pub vrf: Option<String>,
    pub vlan: Option<u16>,
}
