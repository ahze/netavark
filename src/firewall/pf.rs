//! pf firewall driver for FreeBSD.
//!
//! Rules live in anchors under `netavark/`, loaded and flushed directly
//! through `libpfctl` (`/dev/pf`). The host's pf.conf has to include them:
//!
//! ```text
//! nat-anchor "netavark/*"
//! rdr-anchor "netavark/*"
//! anchor "netavark/*"
//! ```
//!
//! One anchor per network holds its outbound NAT, its isolation rules, and
//! when isolated its own `<isolated>` table listing the peer subnets it may
//! not reach; one anchor per network and container holds that container's
//! port redirects, bridge NAT rules, and outbound state rules for
//! redirected traffic (`tag netavark-rdr`) so replies pass `<isolated>`.
//! Because `<isolated>` is defined inside the network anchor rather than in
//! the main ruleset, rules and isolation tables survive `service pf reload`,
//! `service pf restart`, and `pfctl -F all && pfctl -f /etc/pf.conf`.

use std::ffi::{CStr, CString};
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};

use ipnet::{IpNet, Ipv6Net};
use libpfctl::{
    new_state_kill, new_table, table_address_ipv4_network, table_address_ipv6_network,
    Direction as PfDirection, Pfctl, PoolType, RuleAction, RuleBuilder, RulesetKind, TableAddress,
    TableFlags, EMPTY_ANCHOR,
};
use log::{debug, warn};
use netlink_packet_route::AddressFamily;

use crate::error::{ErrorWrap, NetavarkError, NetavarkResult};
use crate::firewall;
use crate::network::freebsd;
use crate::network::internal_types::{
    IsolateOption, PortForwardConfig, SetupNetwork, TearDownNetwork, TeardownPortForward,
};
use crate::network::netlink::Socket;
use crate::network::netlink_route::NetlinkRoute;
use crate::network::types::PortMapping;

const ANCHOR_PREFIX: &str = "netavark/";
/// Early sub-anchor prefix for `dns_bind_port` gateway redirects. Because `'-'`
/// (ASCII 45) sorts before `'0'..'9'` and `'A'..'F'`, `netavark/00-<hash>-<id>`
/// is always evaluated before every container's `netavark/<hash>-<id>` rules
/// (including containers publishing port 53 on `(self)`).
const DNS_ANCHOR_PREFIX: &str = "netavark/00-";
/// Anchor-local table listing the peer subnets that this network may not reach.
const ISOLATED_TABLE: &str = "isolated";
/// Anchor-local table listing on-link prefixes allowed on `--internal` bridges.
const ONLINK_TABLE: &str = "onlink";
/// Tag applied to port-forwarded connections so replies pass `<isolated>`.
const RDR_TAG: &str = "netavark-rdr";

/// Default ephemeral port range used by `pfctl` for outbound NAT rules.
const PF_NAT_PROXY_PORT_LOW: u16 = 50001;
const PF_NAT_PROXY_PORT_HIGH: u16 = 65535;
/// TCP flags for `pfctl`'s default `flags S/SA` on `pass` rules.
const TH_SYN: u8 = 0x02;
const TH_ACK: u8 = 0x10;

pub struct Pf {
    config_dir: PathBuf,
}

pub fn new(config_dir: PathBuf) -> NetavarkResult<Box<dyn firewall::FirewallDriver>> {
    Ok(Box::new(Pf { config_dir }))
}

impl firewall::FirewallDriver for Pf {
    fn driver_name(&self) -> &str {
        firewall::PF
    }

    fn setup_network(&self, network_setup: SetupNetwork) -> NetavarkResult<()> {
        let _lock = firewall::state::lock_pf(&self.config_dir)?;
        let mut all_networks = firewall::state::read_network_configs(&self.config_dir)?;
        all_networks.retain(|n| n.network_hash_name != network_setup.network_hash_name);
        all_networks.push(network_setup);
        let self_idx = all_networks.len() - 1;
        let self_net = &all_networks[self_idx];

        let mut to_load: Vec<&SetupNetwork> = Vec::with_capacity(all_networks.len());
        to_load.push(self_net);
        if has_subnets(self_net) {
            for peer in &all_networks[..self_idx] {
                if peer_needs_reload(peer, self_net) {
                    to_load.push(peer);
                }
            }
        }

        let (egress_v4, egress_v6) = if to_load.iter().any(|n| !n.internal && has_subnets(n)) {
            egress_interfaces()?
        } else {
            (None, None)
        };

        let pf = open_pf()?;
        for net in to_load {
            if !net.internal {
                for &sub in net.subnets.iter().flatten() {
                    if sub.addr().is_ipv4() && egress_v4.is_none() {
                        debug!(
                            "no IPv4 default route found; skipping outbound pf NAT for network {}",
                            net.network_id
                        );
                    } else if sub.addr().is_ipv6() && egress_v6.is_none() {
                        debug!(
                            "no IPv6 default route found; skipping outbound pf NAT for network {}",
                            net.network_id
                        );
                    }
                }
            }
            let spec = network_spec(
                net,
                &all_networks,
                egress_v4.as_deref(),
                egress_v6.as_deref(),
            );
            replace_anchor(&pf, &network_anchor(&net.network_hash_name), &spec)?;
        }
        Ok(())
    }

    fn teardown_network(&self, tear: TearDownNetwork) -> NetavarkResult<()> {
        if tear.complete_teardown {
            let _lock = firewall::state::lock_pf(&self.config_dir)?;
            let mut all_networks = firewall::state::read_network_configs(&self.config_dir)?;
            // A concurrent setup for the same network may have re-created its
            // network state file after remove_fw_config ran; leave the anchor alive.
            if all_networks
                .iter()
                .any(|n| n.network_hash_name == tear.config.network_hash_name)
            {
                return Ok(());
            }
            let Some(pf) = open_pf_for_teardown()? else {
                return Ok(());
            };
            flush_anchor(&pf, &network_anchor(&tear.config.network_hash_name))?;
            if has_subnets(&tear.config) {
                all_networks.retain(|n| n.network_hash_name != tear.config.network_hash_name);
                let peers: Vec<&SetupNetwork> = all_networks
                    .iter()
                    .filter(|n| peer_needs_reload(n, &tear.config))
                    .collect();
                if !peers.is_empty() {
                    let (egress_v4, egress_v6) = egress_interfaces()?;
                    for peer in peers {
                        let spec = network_spec(
                            peer,
                            &all_networks,
                            egress_v4.as_deref(),
                            egress_v6.as_deref(),
                        );
                        replace_anchor(&pf, &network_anchor(&peer.network_hash_name), &spec)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn setup_port_forward(&self, setup_portfw: PortForwardConfig) -> NetavarkResult<()> {
        let _lock = firewall::state::lock_pf(&self.config_dir)?;
        let stored_bridge = firewall::state::read_network_configs(&self.config_dir)
            .ok()
            .and_then(|nets| {
                nets.into_iter()
                    .find(|n| n.network_hash_name == setup_portfw.network_hash_name)
                    .map(|n| n.bridge_name)
            });
        let lookup = |sub: &IpNet| stored_bridge.clone().or_else(|| interface_for_subnet(sub));
        let dns = dns_spec(&setup_portfw);
        let ctr = container_spec(&setup_portfw, &lookup)?;
        let pf = open_pf()?;

        let dns_name = dns_anchor(&setup_portfw.network_hash_name, &setup_portfw.container_id);
        if dns.is_empty() {
            flush_anchor(&pf, &dns_name)?;
        } else {
            replace_anchor(&pf, &dns_name, &dns)?;
        }

        let ctr_name =
            container_anchor(&setup_portfw.network_hash_name, &setup_portfw.container_id);
        if ctr.is_empty() {
            flush_anchor(&pf, &ctr_name)?;
        } else {
            replace_anchor(&pf, &ctr_name, &ctr)?;
        }
        Ok(())
    }

    fn teardown_port_forward(&self, tear: TeardownPortForward) -> NetavarkResult<()> {
        let _lock = firewall::state::lock_pf(&self.config_dir)?;
        let Some(pf) = open_pf_for_teardown()? else {
            return Ok(());
        };
        let dns_res = flush_anchor(
            &pf,
            &dns_anchor(&tear.config.network_hash_name, &tear.config.container_id),
        );
        let ctr_res = flush_anchor(
            &pf,
            &container_anchor(&tear.config.network_hash_name, &tear.config.container_id),
        );
        for ip in [tear.config.container_ip_v4, tear.config.container_ip_v6]
            .into_iter()
            .flatten()
        {
            kill_container_states(&pf, ip);
        }
        dns_res?;
        ctr_res
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Family {
    Inet,
    Inet6,
}

impl Family {
    fn from_ip(ip: IpAddr) -> Self {
        if ip.is_ipv4() {
            Self::Inet
        } else {
            Self::Inet6
        }
    }

    fn apply(self, b: RuleBuilder) -> RuleBuilder {
        match self {
            Self::Inet => b.ipv4(),
            Self::Inet6 => b.ipv6(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Proto {
    Tcp,
    Udp,
    Sctp,
}

impl Proto {
    fn parse(s: &str) -> NetavarkResult<Self> {
        match s {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "sctp" => Ok(Self::Sctp),
            other => Err(NetavarkError::msg(format!(
                "unsupported pf port-forward protocol: {other}"
            ))),
        }
    }

    fn as_ipproto(self) -> u8 {
        match self {
            Self::Tcp => libc::IPPROTO_TCP as u8,
            Self::Udp => libc::IPPROTO_UDP as u8,
            Self::Sctp => libc::IPPROTO_SCTP as u8,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Endpoint {
    Any,
    Addr(IpAddr),
    Subnet { net: IpNet, negated: bool },
    DynIface(String),
    Table { name: String, negated: bool },
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PoolTarget {
    Addr(IpAddr),
    DynIface(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PortSpec {
    Single(u16),
    Range(u16, u16),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Direction {
    In,
    Out,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FilterAction {
    Pass,
    Block,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct NatRule {
    ifname: String,
    family: Family,
    proto: Option<Proto>,
    src: Endpoint,
    dst: Endpoint,
    dst_port: Option<PortSpec>,
    target: PoolTarget,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RdrRule {
    ifname: Option<String>,
    family: Family,
    proto: Proto,
    src: Endpoint,
    dst: Endpoint,
    dst_port: PortSpec,
    tag: Option<String>,
    target_ip: IpAddr,
    target_port: PortSpec,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FilterRule {
    action: FilterAction,
    direction: Direction,
    ifname: String,
    family: Family,
    src: Endpoint,
    dst: Endpoint,
    tagged: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct AnchorSpec {
    table: Option<(&'static str, Vec<IpNet>)>,
    nat_rules: Vec<NatRule>,
    rdr_rules: Vec<RdrRule>,
    filter_rules: Vec<FilterRule>,
}

impl AnchorSpec {
    fn is_empty(&self) -> bool {
        self.table.is_none()
            && self.nat_rules.is_empty()
            && self.rdr_rules.is_empty()
            && self.filter_rules.is_empty()
    }
}

fn isolated(network_setup: &SetupNetwork) -> bool {
    matches!(
        network_setup.isolation,
        IsolateOption::Normal | IsolateOption::Strict
    )
}

fn has_subnets(network_setup: &SetupNetwork) -> bool {
    network_setup
        .subnets
        .as_ref()
        .is_some_and(|s| !s.is_empty())
}

/// Whether `peer`'s `<isolated>` table may include or drop `changed`'s subnets.
fn peer_needs_reload(peer: &SetupNetwork, changed: &SetupNetwork) -> bool {
    if peer.internal || !has_subnets(peer) {
        return false;
    }
    match peer.isolation {
        IsolateOption::Strict => true,
        IsolateOption::Normal => isolated(changed),
        IsolateOption::Never => false,
    }
}

/// Peer subnets that `network_setup` must block in its `<isolated>` table:
/// every other network's subnets under `strict`, or isolated peers under `normal`.
fn isolated_peers(network_setup: &SetupNetwork, all_networks: &[SetupNetwork]) -> Vec<IpNet> {
    let mut peers = Vec::new();
    for other in all_networks {
        if other.network_hash_name == network_setup.network_hash_name {
            continue;
        }
        let include = match network_setup.isolation {
            IsolateOption::Strict => true,
            IsolateOption::Normal => isolated(other),
            IsolateOption::Never => false,
        };
        if include {
            peers.extend(other.subnets.iter().flatten().copied());
        }
    }
    peers.sort();
    peers.dedup();
    peers
}

/// Prefixes allowed on an `--internal` bridge: the network's own subnets plus
/// IPv6 link-local, solicited-node multicast, and DAD unspecified addresses
/// when IPv6 is configured on the network.
fn internal_onlink_prefixes(network_setup: &SetupNetwork) -> Vec<IpNet> {
    let mut addrs: Vec<IpNet> = network_setup.subnets.iter().flatten().copied().collect();
    if addrs.iter().any(|n| matches!(n, IpNet::V6(_))) {
        addrs.push(IpNet::V6(
            Ipv6Net::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10).expect("valid fe80::/10"),
        ));
        addrs.push(IpNet::V6(
            Ipv6Net::new(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0), 16).expect("valid ff02::/16"),
        ));
        addrs.push(IpNet::V6(
            Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 128).expect("valid ::/128"),
        ));
    }
    addrs.sort();
    addrs.dedup();
    addrs
}

/// The rules of a network: optional anchor-local `<isolated>` or `<onlink>`
/// table, outbound NAT on the family's default-route egress interface (unless
/// internal or offline), and bidirectional isolation filter rules on the bridge.
///
/// Netavark intentionally emits no general `pass` rules for ordinary container
/// traffic (`pass out quick ... tagged netavark-rdr` only admits host-redirected
/// published ports before `block out quick`), so later `block` rules in the
/// host's `/etc/pf.conf` are never bypassed and floating states created on
/// non-isolated interfaces cannot enter `--internal` or isolated bridges.
fn network_spec(
    network_setup: &SetupNetwork,
    all_networks: &[SetupNetwork],
    egress_v4: Option<&str>,
    egress_v6: Option<&str>,
) -> AnchorSpec {
    let mut spec = AnchorSpec::default();
    if !has_subnets(network_setup) {
        return spec;
    }
    let bridge = &network_setup.bridge_name;
    let v6_multicast = IpNet::V6(
        Ipv6Net::new(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8).expect("valid ff00::/8"),
    );

    if network_setup.internal {
        spec.table = Some((ONLINK_TABLE, internal_onlink_prefixes(network_setup)));
        let not_onlink = Endpoint::Table {
            name: ONLINK_TABLE.to_string(),
            negated: true,
        };
        for family in [Family::Inet, Family::Inet6] {
            for direction in [Direction::In, Direction::Out] {
                spec.filter_rules.push(FilterRule {
                    action: FilterAction::Block,
                    direction,
                    ifname: bridge.clone(),
                    family,
                    src: not_onlink.clone(),
                    dst: Endpoint::Any,
                    tagged: None,
                });
                spec.filter_rules.push(FilterRule {
                    action: FilterAction::Block,
                    direction,
                    ifname: bridge.clone(),
                    family,
                    src: Endpoint::Any,
                    dst: not_onlink.clone(),
                    tagged: None,
                });
            }
        }
        return spec;
    }

    for &subnet in network_setup.subnets.iter().flatten() {
        match subnet {
            IpNet::V4(_) => {
                let Some(egress) = egress_v4.filter(|s| !s.is_empty()) else {
                    continue;
                };
                let target = match network_setup.outbound_addr4 {
                    Some(addr) => PoolTarget::Addr(IpAddr::V4(addr)),
                    None => PoolTarget::DynIface(egress.to_string()),
                };
                spec.nat_rules.push(NatRule {
                    ifname: egress.to_string(),
                    family: Family::Inet,
                    proto: None,
                    src: Endpoint::Subnet {
                        net: subnet,
                        negated: false,
                    },
                    dst: Endpoint::Any,
                    dst_port: None,
                    target,
                });
            }
            IpNet::V6(_) => {
                let Some(egress) = egress_v6.filter(|s| !s.is_empty()) else {
                    continue;
                };
                let target = match network_setup.outbound_addr6 {
                    Some(addr) => PoolTarget::Addr(IpAddr::V6(addr)),
                    None => PoolTarget::DynIface(egress.to_string()),
                };
                spec.nat_rules.push(NatRule {
                    ifname: egress.to_string(),
                    family: Family::Inet6,
                    proto: None,
                    src: Endpoint::Subnet {
                        net: subnet,
                        negated: false,
                    },
                    dst: Endpoint::Subnet {
                        net: v6_multicast,
                        negated: true,
                    },
                    dst_port: None,
                    target,
                });
            }
        }
    }

    if isolated(network_setup) {
        spec.table = Some((ISOLATED_TABLE, isolated_peers(network_setup, all_networks)));
        let isolated_tbl = Endpoint::Table {
            name: ISOLATED_TABLE.to_string(),
            negated: false,
        };
        for family in [Family::Inet, Family::Inet6] {
            // `netavark/<hash>` sorts before `netavark/<hash>-<id>` in `pf`, so
            // redirected published-port packets (`tag netavark-rdr`) must pass
            // outbound here before `block out quick ... from <isolated>`. Emitting
            // both families also prevents an IPv4-only isolated bridge (which
            // still gets an `fe80::` link-local address on FreeBSD) from routing
            // IPv6 into `<isolated>` peer subnets when global IPv6 forwarding is on.
            spec.filter_rules.push(FilterRule {
                action: FilterAction::Pass,
                direction: Direction::Out,
                ifname: bridge.clone(),
                family,
                src: Endpoint::Any,
                dst: Endpoint::Any,
                tagged: Some(RDR_TAG.to_string()),
            });
            spec.filter_rules.push(FilterRule {
                action: FilterAction::Block,
                direction: Direction::In,
                ifname: bridge.clone(),
                family,
                src: Endpoint::Any,
                dst: isolated_tbl.clone(),
                tagged: None,
            });
            spec.filter_rules.push(FilterRule {
                action: FilterAction::Block,
                direction: Direction::Out,
                ifname: bridge.clone(),
                family,
                src: isolated_tbl.clone(),
                dst: Endpoint::Any,
                tagged: None,
            });
        }
    }
    spec
}

/// Gateway port-53 redirects when `aardvark-dns` listens on a non-53 port,
/// scoped to the container's address and placed in `netavark/00-<hash>-<id>`
/// so they precede container port-53 mappings without intercepting LAN DNS on
/// unmanaged host bridges.
fn dns_spec(setup_portfw: &PortForwardConfig) -> AnchorSpec {
    let mut spec = AnchorSpec::default();
    if setup_portfw.dns_port != 53 {
        for &ip in setup_portfw.dns_server_ips {
            let family = Family::from_ip(ip);
            let Some(src_ip) = (match family {
                Family::Inet => setup_portfw.container_ip_v4,
                Family::Inet6 => setup_portfw.container_ip_v6,
            }) else {
                continue;
            };
            for proto in [Proto::Tcp, Proto::Udp] {
                spec.rdr_rules.push(RdrRule {
                    ifname: None,
                    family,
                    proto,
                    src: Endpoint::Addr(src_ip),
                    dst: Endpoint::Addr(ip),
                    dst_port: PortSpec::Single(53),
                    tag: None,
                    target_ip: ip,
                    target_port: PortSpec::Single(setup_portfw.dns_port),
                });
            }
        }
    }
    spec
}

/// Validate port mappings against `pf` constraints during `Bridge::validate`
/// before any interfaces or anchors are created.
pub(crate) fn validate_port_mappings(
    port_mappings: &Option<Vec<PortMapping>>,
) -> NetavarkResult<()> {
    for port in port_mappings.iter().flatten() {
        let _ = port_spec(port.host_port, port.range)?;
        let _ = port_spec(port.container_port, port.range)?;
        for proto_str in port.protocol.split(',') {
            let proto_str = proto_str.trim();
            if proto_str.is_empty() {
                continue;
            }
            let proto = Proto::parse(proto_str)?;
            if proto == Proto::Sctp && port.host_port != port.container_port {
                return Err(NetavarkError::msg(format!(
                    "FreeBSD pf does not rewrite SCTP destination ports on rdr (host port {} != container port {})",
                    port.host_port, port.container_port
                )));
            }
        }
    }
    Ok(())
}

/// The published-port rules of one container on one network. `bridge` names
/// the host interface of a subnet.
fn container_spec(
    setup_portfw: &PortForwardConfig,
    bridge: &dyn Fn(&IpNet) -> Option<String>,
) -> NetavarkResult<AnchorSpec> {
    let mut spec = AnchorSpec::default();

    if !setup_portfw.internal {
        if let (Some(ip), Some(subnet)) = (setup_portfw.container_ip_v4, setup_portfw.subnet_v4) {
            port_rules(&mut spec, ip, subnet, setup_portfw, bridge)?;
        }
        if let (Some(ip), Some(subnet)) = (setup_portfw.container_ip_v6, setup_portfw.subnet_v6) {
            port_rules(&mut spec, ip, subnet, setup_portfw, bridge)?;
        }
    }
    Ok(spec)
}

/// Redirects and bridge NAT for one address family of a container, plus an
/// outbound state rule on the bridge for redirected traffic (`tag netavark-rdr`)
/// so replies from the container pass peer `<isolated>` rules. NAT is limited
/// to loopback and the bridge's own subnet when this is the sole default route,
/// or widened to all sources when another network or `no_default_route` would
/// send replies elsewhere.
fn port_rules(
    spec: &mut AnchorSpec,
    ip: IpAddr,
    subnet: IpNet,
    setup_portfw: &PortForwardConfig,
    bridge: &dyn Fn(&IpNet) -> Option<String>,
) -> NetavarkResult<()> {
    let family = Family::from_ip(ip);
    let bridge = bridge(&subnet).ok_or_else(|| {
        NetavarkError::msg(format!("no host interface has an address in {subnet}"))
    })?;
    let nat_sources: Vec<Endpoint> = if setup_portfw.snat_all {
        vec![Endpoint::Any]
    } else {
        vec![
            Endpoint::DynIface("lo0".to_string()),
            Endpoint::Subnet {
                net: subnet,
                negated: false,
            },
        ]
    };
    let mut emitted = false;

    for port in setup_portfw.port_mappings.iter().flatten() {
        let Some((rdr_ifname, host)) = host_endpoint(port, ip.is_ipv4())? else {
            continue;
        };
        let host_ports = port_spec(port.host_port, port.range)?;
        let container_ports = port_spec(port.container_port, port.range)?;
        for proto_str in port.protocol.split(',') {
            let proto_str = proto_str.trim();
            if proto_str.is_empty() {
                continue;
            }
            let proto = Proto::parse(proto_str)?;
            if proto == Proto::Sctp && port.host_port != port.container_port {
                return Err(NetavarkError::msg(format!(
                    "FreeBSD pf does not rewrite SCTP destination ports on rdr (host port {} != container port {})",
                    port.host_port, port.container_port
                )));
            }
            emitted = true;
            spec.rdr_rules.push(RdrRule {
                ifname: rdr_ifname.clone(),
                family,
                proto,
                src: Endpoint::Any,
                dst: host.clone(),
                dst_port: host_ports,
                tag: Some(RDR_TAG.to_string()),
                target_ip: ip,
                target_port: container_ports,
            });
            for src in &nat_sources {
                let nat_rule = NatRule {
                    ifname: bridge.clone(),
                    family,
                    proto: Some(proto),
                    src: src.clone(),
                    dst: Endpoint::Addr(ip),
                    dst_port: Some(container_ports),
                    target: PoolTarget::DynIface(bridge.clone()),
                };
                if !spec.nat_rules.contains(&nat_rule) {
                    spec.nat_rules.push(nat_rule);
                }
            }
        }
    }
    if emitted {
        // rdr pass skips filter evaluation only on entry; without an outbound
        // state on the target bridge, isolated peer bridges drop the reply.
        spec.filter_rules.push(FilterRule {
            action: FilterAction::Pass,
            direction: Direction::Out,
            ifname: bridge,
            family,
            src: Endpoint::Any,
            dst: Endpoint::Addr(ip),
            tagged: Some(RDR_TAG.to_string()),
        });
    }
    Ok(())
}

/// The optional interface constraint and destination the redirect matches.
/// `0.0.0.0` is restricted to IPv4, `::` to IPv6, and loopback host IPs are
/// scoped to `lo0` so off-link IPv6 packets addressed to `::1` cannot match
/// `rdr pass` before `ip6_input`'s loopback scope check.
fn host_endpoint(
    port: &PortMapping,
    v4: bool,
) -> NetavarkResult<Option<(Option<String>, Endpoint)>> {
    match port.host_ip.as_str() {
        "" => return Ok(Some((None, Endpoint::DynIface("self".to_string())))),
        "0.0.0.0" => {
            return Ok(v4.then(|| (None, Endpoint::DynIface("self".to_string()))));
        }
        "::" => {
            return Ok((!v4).then(|| (None, Endpoint::DynIface("self".to_string()))));
        }
        _ => {}
    }
    let host_ip: IpAddr = port.host_ip.parse().map_err(|_| {
        NetavarkError::msg(format!(
            "invalid host ip {} for port {}",
            port.host_ip, port.host_port
        ))
    })?;
    if host_ip.is_ipv4() != v4 {
        return Ok(None);
    }
    let ifname = host_ip.is_loopback().then(|| "lo0".to_string());
    Ok(Some((ifname, Endpoint::Addr(host_ip))))
}

fn port_spec(start: u16, range: u16) -> NetavarkResult<PortSpec> {
    if range > 1 {
        let end = start.checked_add(range - 1).ok_or_else(|| {
            NetavarkError::msg(format!(
                "port range {start} + {range} exceeds maximum port 65535"
            ))
        })?;
        Ok(PortSpec::Range(start, end))
    } else {
        Ok(PortSpec::Single(start))
    }
}

fn network_anchor(network_hash_name: &str) -> String {
    format!("{ANCHOR_PREFIX}{network_hash_name}")
}

fn container_anchor(network_hash_name: &str, container_id: &str) -> String {
    let id = container_id.get(..12).unwrap_or(container_id);
    format!("{ANCHOR_PREFIX}{network_hash_name}-{id}")
}

fn dns_anchor(network_hash_name: &str, container_id: &str) -> String {
    let id = container_id.get(..12).unwrap_or(container_id);
    format!("{DNS_ANCHOR_PREFIX}{network_hash_name}-{id}")
}

/// Per-family default-route egress interfaces (`(ipv4_ifname, ipv6_ifname)`).
/// Missing default routes return `None` rather than failing container startup
/// on offline, air-gapped, or split-tunnel hosts.
fn egress_interfaces() -> NetavarkResult<(Option<String>, Option<String>)> {
    let mut host = Socket::<NetlinkRoute>::new().wrap("host netlink socket")?;
    let routes = host.dump_routes(None).wrap("dump routes")?;
    let mut v4_if = None;
    let mut v6_if = None;
    for route in routes {
        if route.header.destination_prefix_length != 0 {
            continue;
        }
        let slot = match route.header.address_family {
            AddressFamily::Inet if v4_if.is_none() => &mut v4_if,
            AddressFamily::Inet6 if v6_if.is_none() => &mut v6_if,
            _ => continue,
        };
        for nla in route.attributes {
            if let netlink_packet_route::route::RouteAttribute::Oif(oif) = nla {
                if oif > 0 {
                    if let Ok(name) = freebsd::interface_name(oif) {
                        if !name.is_empty() {
                            *slot = Some(name);
                            break;
                        }
                    }
                }
            }
        }
        if v4_if.is_some() && v6_if.is_some() {
            break;
        }
    }
    Ok((v4_if, v6_if))
}

/// The host interface with an address inside `subnet`: the bridge.
fn interface_for_subnet(subnet: &IpNet) -> Option<String> {
    let addrs = match nix::ifaddrs::getifaddrs() {
        Ok(addrs) => addrs,
        Err(e) => {
            warn!("getifaddrs: {e}");
            return None;
        }
    };
    for ifa in addrs {
        let Some(addr) = ifa.address else { continue };
        let ip = if let Some(v4) = addr.as_sockaddr_in() {
            IpAddr::V4(v4.ip())
        } else if let Some(v6) = addr.as_sockaddr_in6() {
            IpAddr::V6(v6.ip())
        } else {
            continue;
        };
        if subnet.contains(&ip) {
            return Some(ifa.interface_name);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// libpfctl adapter
// ---------------------------------------------------------------------------

fn open_pf() -> NetavarkResult<Pfctl> {
    Pfctl::open().map_err(|e| NetavarkError::msg(format!("open /dev/pf: {e}")))
}

/// Open `/dev/pf` for teardown, treating an unloaded `pf` kernel module
/// (`ENOENT`) as already clean so `podman stop` / `podman rm` cannot wedge.
fn open_pf_for_teardown() -> NetavarkResult<Option<Pfctl>> {
    match Pfctl::open() {
        Ok(pf) => Ok(Some(pf)),
        Err(e)
            if is_errno(&e, libc::ENOENT)
                || matches!(e, libpfctl::Error::Io(ref io_err) if io_err.kind() == io::ErrorKind::NotFound) =>
        {
            warn!("/dev/pf is not present; skipping pf anchor teardown");
            Ok(None)
        }
        Err(e) => Err(NetavarkError::msg(format!("open /dev/pf: {e}"))),
    }
}

fn cstr(s: &str, label: &str) -> NetavarkResult<CString> {
    CString::new(s).map_err(|e| NetavarkError::msg(format!("invalid {label} {s:?}: {e}")))
}

fn pf_err(op: &str, anchor: &str, err: libpfctl::Error) -> NetavarkError {
    NetavarkError::msg(format!("libpfctl {op} on anchor {anchor}: {err}"))
}

fn is_errno(err: &libpfctl::Error, code: i32) -> bool {
    matches!(err, libpfctl::Error::Io(io_err) if io_err.raw_os_error() == Some(code))
}

fn is_missing_table_err(err: &libpfctl::Error) -> bool {
    is_errno(err, libc::ENOENT)
        || is_errno(err, libc::ENODEV)
        || is_errno(err, libc::ESRCH)
        || matches!(err, libpfctl::Error::Io(io_err) if io_err.kind() == io::ErrorKind::NotFound)
}

fn apply_src(b: RuleBuilder, anchor: &str, endpoint: &Endpoint) -> NetavarkResult<RuleBuilder> {
    match endpoint {
        Endpoint::Any => Ok(b),
        Endpoint::Addr(IpAddr::V4(v4)) => Ok(b.source_ipv4(*v4)),
        Endpoint::Addr(IpAddr::V6(v6)) => Ok(b.source_ipv6(*v6)),
        Endpoint::Subnet {
            net: IpNet::V4(v4),
            negated,
        } => {
            let b = b
                .source_ipv4_network(v4.network(), v4.prefix_len())
                .map_err(|e| pf_err("source_ipv4_network", anchor, e))?;
            Ok(if *negated { b.source_negated() } else { b })
        }
        Endpoint::Subnet {
            net: IpNet::V6(v6),
            negated,
        } => {
            let b = b
                .source_ipv6_network(v6.network(), v6.prefix_len())
                .map_err(|e| pf_err("source_ipv6_network", anchor, e))?;
            Ok(if *negated { b.source_negated() } else { b })
        }
        Endpoint::DynIface(ifname) => {
            let c = cstr(ifname, "interface")?;
            b.source_dynamic_interface(&c)
                .map_err(|e| pf_err("source_dynamic_interface", anchor, e))
        }
        Endpoint::Table { name, negated } => {
            let c = cstr(name, "table")?;
            let b = b
                .source_table(&c)
                .map_err(|e| pf_err("source_table", anchor, e))?;
            Ok(if *negated { b.source_negated() } else { b })
        }
    }
}

fn apply_dst(
    b: RuleBuilder,
    anchor: &str,
    endpoint: &Endpoint,
    port: Option<PortSpec>,
) -> NetavarkResult<RuleBuilder> {
    let b = match endpoint {
        Endpoint::Any => b,
        Endpoint::Addr(IpAddr::V4(v4)) => b.destination_ipv4(*v4),
        Endpoint::Addr(IpAddr::V6(v6)) => b.destination_ipv6(*v6),
        Endpoint::Subnet {
            net: IpNet::V4(v4),
            negated,
        } => {
            let b = b
                .destination_ipv4_network(v4.network(), v4.prefix_len())
                .map_err(|e| pf_err("destination_ipv4_network", anchor, e))?;
            if *negated {
                b.destination_negated()
            } else {
                b
            }
        }
        Endpoint::Subnet {
            net: IpNet::V6(v6),
            negated,
        } => {
            let b = b
                .destination_ipv6_network(v6.network(), v6.prefix_len())
                .map_err(|e| pf_err("destination_ipv6_network", anchor, e))?;
            if *negated {
                b.destination_negated()
            } else {
                b
            }
        }
        Endpoint::DynIface(ifname) => {
            let c = cstr(ifname, "interface")?;
            b.destination_dynamic_interface(&c)
                .map_err(|e| pf_err("destination_dynamic_interface", anchor, e))?
        }
        Endpoint::Table { name, negated } => {
            let c = cstr(name, "table")?;
            let b = b
                .destination_table(&c)
                .map_err(|e| pf_err("destination_table", anchor, e))?;
            if *negated {
                b.destination_negated()
            } else {
                b
            }
        }
    };
    Ok(match port {
        None => b,
        Some(PortSpec::Single(p)) => b.destination_port(p),
        Some(PortSpec::Range(start, end)) => b.destination_port_range(start, end),
    })
}

fn build_nat_rule(spec: &NatRule, anchor: &str) -> NetavarkResult<RuleBuilder> {
    let ifname = cstr(&spec.ifname, "ifname")?;
    let mut b = spec
        .family
        .apply(RuleBuilder::new(RuleAction::Nat))
        .interface(&ifname)
        .map_err(|e| pf_err("interface", anchor, e))?;
    if let Some(proto) = spec.proto {
        b = b.protocol(proto.as_ipproto());
    }
    b = apply_src(b, anchor, &spec.src)?;
    b = apply_dst(b, anchor, &spec.dst, spec.dst_port)?;
    b = match &spec.target {
        PoolTarget::DynIface(ifname) => {
            let c = cstr(ifname, "interface")?;
            b.translation_dynamic_interface(&c, PoolType::RoundRobin)
                .map_err(|e| pf_err("translation_dynamic_interface", anchor, e))?
        }
        PoolTarget::Addr(IpAddr::V4(v4)) => b.translation(*v4, PoolType::RoundRobin),
        PoolTarget::Addr(IpAddr::V6(v6)) => b.translation_ipv6(*v6, PoolType::RoundRobin),
    };
    Ok(b.rpool_proxy_port(PF_NAT_PROXY_PORT_LOW, PF_NAT_PROXY_PORT_HIGH))
}

fn build_rdr_rule(spec: &RdrRule, anchor: &str) -> NetavarkResult<RuleBuilder> {
    let mut b = spec
        .family
        .apply(RuleBuilder::new(RuleAction::Rdr).natpass())
        .protocol(spec.proto.as_ipproto());
    if let Some(ifname) = &spec.ifname {
        let c = cstr(ifname, "ifname")?;
        b = b
            .interface(&c)
            .map_err(|e| pf_err("interface", anchor, e))?;
    }
    b = apply_src(b, anchor, &spec.src)?;
    b = apply_dst(b, anchor, &spec.dst, Some(spec.dst_port))?;
    if let Some(tag) = &spec.tag {
        let c = cstr(tag, "tag")?;
        b = b.tag(&c).map_err(|e| pf_err("tag", anchor, e))?;
    }
    // libpfctl 0.1.6's RuleBuilder::build() checks `nat.opts == 0` on Rdr
    // rules, so PoolType::None (PF_POOL_NONE = 0) is rejected as missing a pool.
    b = match spec.target_ip {
        IpAddr::V4(v4) => b.translation(v4, PoolType::RoundRobin),
        IpAddr::V6(v6) => b.translation_ipv6(v6, PoolType::RoundRobin),
    };
    let (start, end) = match spec.target_port {
        PortSpec::Single(p) => (p, p),
        PortSpec::Range(start, end) => (start, end),
    };
    Ok(b.rpool_proxy_port(start, end))
}

fn build_filter_rule(spec: &FilterRule, anchor: &str) -> NetavarkResult<RuleBuilder> {
    let action = match spec.action {
        FilterAction::Pass => RuleAction::Pass,
        FilterAction::Block => RuleAction::Block,
    };
    let dir = match spec.direction {
        Direction::In => PfDirection::In,
        Direction::Out => PfDirection::Out,
    };
    let ifname = cstr(&spec.ifname, "ifname")?;
    let mut b = spec
        .family
        .apply(RuleBuilder::new(action).direction(dir).quick())
        .interface(&ifname)
        .map_err(|e| pf_err("interface", anchor, e))?;
    if spec.action == FilterAction::Pass {
        b = b.keep_state().tcp_flags(TH_SYN, TH_SYN | TH_ACK);
    }
    b = apply_src(b, anchor, &spec.src)?;
    b = apply_dst(b, anchor, &spec.dst, None)?;
    if let Some(tagged) = &spec.tagged {
        let c = cstr(tagged, "tagged")?;
        b = b.tagged(&c).map_err(|e| pf_err("tagged", anchor, e))?;
    }
    Ok(b)
}

fn to_table_address(net: IpNet, anchor: &str) -> NetavarkResult<TableAddress> {
    match net {
        IpNet::V4(v4) => table_address_ipv4_network(v4.network(), v4.prefix_len())
            .map_err(|e| pf_err("table_address_ipv4_network", anchor, e)),
        IpNet::V6(v6) => table_address_ipv6_network(v6.network(), v6.prefix_len())
            .map_err(|e| pf_err("table_address_ipv6_network", anchor, e)),
    }
}

fn replace_anchor_table(
    pf: &Pfctl,
    anchor: &str,
    anchor_c: &CStr,
    name: &str,
    addrs: &[IpNet],
) -> NetavarkResult<()> {
    let table_name = cstr(name, "table")?;
    let mut table = new_table(&table_name, anchor_c, TableFlags::PERSIST.bits() as u32)
        .map_err(|e| pf_err("new_table", anchor, e))?;
    pf.add_table(&mut table, 0)
        .map_err(|e| pf_err("add_table", anchor, e))?;
    let mut pfr_addrs: Vec<TableAddress> = addrs
        .iter()
        .copied()
        .map(|net| to_table_address(net, anchor))
        .collect::<NetavarkResult<_>>()?;
    pf.table_set_addresses(&mut table, &mut pfr_addrs, 0)
        .map_err(|e| pf_err("table_set_addresses", anchor, e))?;
    Ok(())
}

fn delete_anchor_table(
    pf: &Pfctl,
    anchor: &str,
    anchor_c: &CStr,
    name: &str,
) -> NetavarkResult<()> {
    let table_name = cstr(name, "table")?;
    let mut table =
        new_table(&table_name, anchor_c, 0).map_err(|e| pf_err("new_table", anchor, e))?;
    if let Err(e) = pf.delete_table(&mut table, 0) {
        if !is_missing_table_err(&e) {
            return Err(pf_err("delete_table", anchor, e));
        }
    }
    Ok(())
}

fn replace_anchor(pf: &Pfctl, anchor: &str, spec: &AnchorSpec) -> NetavarkResult<()> {
    debug!("loading pf anchor {anchor} via libpfctl: {spec:?}");
    let anchor_c = cstr(anchor, "anchor")?;

    // 1. Anchor-local `<isolated>` or `<onlink>` table (when configured).
    if let Some((table_name, addrs)) = &spec.table {
        replace_anchor_table(pf, anchor, &anchor_c, table_name, addrs)?;
    }

    // 2. Atomically replace NAT, RDR, and filter rulesets on this anchor.
    let mut tx = pf
        .begin_many_on(
            &[RulesetKind::Nat, RulesetKind::Rdr, RulesetKind::Filter],
            &anchor_c,
        )
        .map_err(|e| pf_err("begin_many_on", anchor, e))?;
    for nat in &spec.nat_rules {
        let rule = build_nat_rule(nat, anchor)?;
        tx.add_built_rule(RulesetKind::Nat, rule, EMPTY_ANCHOR)
            .map_err(|e| pf_err("add_built_rule(NAT)", anchor, e))?;
    }
    for rdr in &spec.rdr_rules {
        let rule = build_rdr_rule(rdr, anchor)?;
        tx.add_built_rule(RulesetKind::Rdr, rule, EMPTY_ANCHOR)
            .map_err(|e| pf_err("add_built_rule(RDR)", anchor, e))?;
    }
    for filter in &spec.filter_rules {
        let rule = build_filter_rule(filter, anchor)?;
        tx.add_built_rule(RulesetKind::Filter, rule, EMPTY_ANCHOR)
            .map_err(|e| pf_err("add_built_rule(FILTER)", anchor, e))?;
    }
    tx.commit().map_err(|e| pf_err("commit", anchor, e))?;

    // 3. Remove any stale persistent anchor table not referenced by the new spec.
    let active_table = spec.table.as_ref().map(|(name, _)| *name);
    for candidate in [ISOLATED_TABLE, ONLINK_TABLE] {
        if active_table != Some(candidate) {
            delete_anchor_table(pf, anchor, &anchor_c, candidate)?;
        }
    }

    Ok(())
}

fn anchor_exists(pf: &Pfctl, anchor: &str) -> NetavarkResult<bool> {
    let parent = ANCHOR_PREFIX.trim_end_matches('/');
    let parent_c = cstr(parent, "anchor")?;
    'retry: for attempt in 0..4 {
        let anchors = match pf.anchors(&parent_c) {
            Ok(anchors) => anchors,
            Err(e) if is_missing_table_err(&e) => return Ok(false),
            Err(e) if attempt < 3 && is_errno(&e, libc::EBUSY) => continue 'retry,
            // Under heavy teardown churn, treat persistent EBUSY conservatively
            // as potentially present so `flush_anchor` runs its idempotent clears.
            Err(e) if is_errno(&e, libc::EBUSY) => return Ok(true),
            Err(e) => return Err(pf_err("anchors", parent, e)),
        };
        for entry in anchors {
            let entry = match entry {
                Ok(entry) => entry,
                // `pf_purge_thread` or a concurrent teardown can remove an
                // emptied sibling anchor between `DIOCGETRULESETS` and
                // `DIOCGETRULESET`, making the kernel return `EBUSY`.
                Err(e) if attempt < 3 && is_errno(&e, libc::EBUSY) => continue 'retry,
                Err(e) if is_errno(&e, libc::EBUSY) => return Ok(true),
                Err(e) => return Err(pf_err("anchor_iter", parent, e)),
            };
            let full = format!("{parent}/{}", entry.name().to_string_lossy());
            if full == anchor {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    Ok(true)
}

fn flush_anchor(pf: &Pfctl, anchor: &str) -> NetavarkResult<()> {
    if !anchor_exists(pf, anchor)? {
        debug!("pf anchor {anchor} does not exist, nothing to flush");
        return Ok(());
    }
    debug!("flushing pf anchor {anchor} via libpfctl");
    let anchor_c = cstr(anchor, "anchor")?;

    // Order matters in FreeBSD's kernel:
    // 1. `clear_rules` unlinks filter rules first so active `<isolated>` rules
    //    never reference a cleared table.
    // 2. `clear_tables` drops `PFR_TFLAG_PERSIST` on `<isolated>` (note that
    //    `pfr_clr_tables` itself does not call `pf_remove_if_empty_ruleset`
    //    when `ruleset->tables` reaches 0).
    // 3. `clear_nat` commits an empty NAT/RDR transaction last, triggering
    //    `pf_commit_rules` -> `pf_remove_if_empty_ruleset` so anchors without
    //    remaining unlinked rules are removed immediately too.
    if let Err(e) = pf.clear_rules(&anchor_c) {
        if !is_errno(&e, libc::ENOENT) {
            return Err(pf_err("clear_rules", anchor, e));
        }
    }
    let mut table_filter =
        new_table(EMPTY_ANCHOR, &anchor_c, 0).map_err(|e| pf_err("new_table", anchor, e))?;
    if let Err(e) = pf.clear_tables(&mut table_filter, 0) {
        // Anchors without tables (such as container anchors) return ENODEV/ENOENT.
        if !is_missing_table_err(&e) {
            return Err(pf_err("clear_tables", anchor, e));
        }
    }
    if let Err(e) = pf.clear_nat(&anchor_c) {
        if !is_errno(&e, libc::ENOENT) {
            return Err(pf_err("clear_nat", anchor, e));
        }
    }
    Ok(())
}

/// Flush any stale `pf` states for a newly assigned container address on fresh
/// network setup without touching live connections during `firewall-reload` or
/// `enable_container_port_snat`.
pub(crate) fn flush_stale_container_states(
    driver_name: &str,
    config_dir: &Path,
    ip_v4: Option<IpAddr>,
    ip_v6: Option<IpAddr>,
) {
    if driver_name != crate::firewall::PF || (ip_v4.is_none() && ip_v6.is_none()) {
        return;
    }
    let _lock = firewall::state::lock_pf(config_dir);
    let Ok(Some(pf)) = open_pf_for_teardown() else {
        return;
    };
    for ip in [ip_v4, ip_v6].into_iter().flatten() {
        kill_container_states(&pf, ip);
    }
}

/// Kill any existing `pf` state entries (wire and NAT/RDR translated keys, in
/// either direction, plus paired states) involving `ip` so recreated UDP/TCP
/// containers never hit stale `rdr` states pointing at an old container IP.
fn kill_container_states(pf: &Pfctl, ip: IpAddr) {
    for is_src in [true, false] {
        for nat in [false, true] {
            let mut kill = new_state_kill();
            kill.kill_match = true;
            kill.nat = nat;
            let target = if is_src { &mut kill.src } else { &mut kill.dst };
            match ip {
                IpAddr::V4(v4) => {
                    kill.af = libc::AF_INET as libc::sa_family_t;
                    unsafe {
                        target.addr.v.a.addr.__bindgen_anon_1.addr8[..4]
                            .copy_from_slice(&v4.octets());
                        target.addr.v.a.mask.__bindgen_anon_1.addr8[..4].fill(0xff);
                    }
                }
                IpAddr::V6(v6) => {
                    kill.af = libc::AF_INET6 as libc::sa_family_t;
                    target.addr.v.a.addr.__bindgen_anon_1.addr8 = v6.octets();
                    target.addr.v.a.mask.__bindgen_anon_1.addr8 = [0xff; 16];
                }
            }
            if let Err(e) = pf.kill_states(&kill) {
                debug!("kill_states for {ip} (src={is_src}, nat={nat}): {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn net(
        name: &str,
        subnets: Vec<&str>,
        isolation: IsolateOption,
        internal: bool,
    ) -> SetupNetwork {
        SetupNetwork {
            subnets: Some(subnets.into_iter().map(|s| s.parse().unwrap()).collect()),
            bridge_name: format!("br_{name}"),
            network_id: format!("id_{name}"),
            network_hash_name: format!("hash_{name}"),
            isolation,
            dns_port: 53,
            internal,
            dns_enabled: true,
            outbound_addr4: None,
            outbound_addr6: None,
        }
    }

    fn mapping(
        host_ip: &str,
        host_port: u16,
        container_port: u16,
        proto: &str,
        range: u16,
    ) -> PortMapping {
        PortMapping {
            container_port,
            host_ip: host_ip.to_string(),
            host_port,
            protocol: proto.to_string(),
            range,
        }
    }

    #[test]
    fn network_nat_rules() {
        let setup = SetupNetwork {
            subnets: Some(vec![
                "10.89.0.0/24".parse().unwrap(),
                "fd00:89::/64".parse().unwrap(),
            ]),
            bridge_name: "nvtest0".into(),
            network_id: "id".into(),
            network_hash_name: "hash".into(),
            isolation: IsolateOption::Never,
            dns_port: 53,
            internal: false,
            dns_enabled: true,
            outbound_addr4: None,
            outbound_addr6: None,
        };
        let spec = network_spec(
            &setup,
            std::slice::from_ref(&setup),
            Some("re0"),
            Some("re0"),
        );
        assert_eq!(spec.table, None);
        assert!(spec.rdr_rules.is_empty());
        assert!(spec.filter_rules.is_empty());
        assert_eq!(
            spec.nat_rules,
            vec![
                NatRule {
                    ifname: "re0".into(),
                    family: Family::Inet,
                    proto: None,
                    src: Endpoint::Subnet {
                        net: "10.89.0.0/24".parse().unwrap(),
                        negated: false,
                    },
                    dst: Endpoint::Any,
                    dst_port: None,
                    target: PoolTarget::DynIface("re0".into()),
                },
                NatRule {
                    ifname: "re0".into(),
                    family: Family::Inet6,
                    proto: None,
                    src: Endpoint::Subnet {
                        net: "fd00:89::/64".parse().unwrap(),
                        negated: false,
                    },
                    dst: Endpoint::Subnet {
                        net: "ff00::/8".parse().unwrap(),
                        negated: true,
                    },
                    dst_port: None,
                    target: PoolTarget::DynIface("re0".into()),
                },
            ]
        );

        // Split egress (v4 on igb0, v6 tunnel on gif0) and offline (None, None).
        let split_spec = network_spec(
            &setup,
            std::slice::from_ref(&setup),
            Some("igb0"),
            Some("gif0"),
        );
        assert_eq!(split_spec.nat_rules[0].ifname, "igb0");
        assert_eq!(split_spec.nat_rules[1].ifname, "gif0");
        let offline_spec = network_spec(&setup, std::slice::from_ref(&setup), None, None);
        assert!(offline_spec.nat_rules.is_empty());

        let setup = SetupNetwork {
            outbound_addr4: Some(Ipv4Addr::new(192, 168, 86, 5)),
            subnets: Some(vec!["10.89.0.0/24".parse().unwrap()]),
            ..setup
        };
        let spec = network_spec(&setup, std::slice::from_ref(&setup), Some("re0"), None);
        assert_eq!(
            spec.nat_rules,
            vec![NatRule {
                ifname: "re0".into(),
                family: Family::Inet,
                proto: None,
                src: Endpoint::Subnet {
                    net: "10.89.0.0/24".parse().unwrap(),
                    negated: false,
                },
                dst: Endpoint::Any,
                dst_port: None,
                target: PoolTarget::Addr("192.168.86.5".parse().unwrap()),
            }]
        );
    }

    #[test]
    fn isolation_and_internal_rules() {
        let setup = SetupNetwork {
            subnets: Some(vec!["10.89.0.0/24".parse().unwrap()]),
            bridge_name: "nvtest0".into(),
            network_id: "id".into(),
            network_hash_name: "hash".into(),
            isolation: IsolateOption::Strict,
            dns_port: 53,
            internal: false,
            dns_enabled: true,
            outbound_addr4: None,
            outbound_addr6: None,
        };
        let iso_ep = Endpoint::Table {
            name: "isolated".into(),
            negated: false,
        };
        let spec = network_spec(&setup, std::slice::from_ref(&setup), Some("re0"), None);
        assert_eq!(spec.table, Some(("isolated", vec![])));
        assert_eq!(spec.nat_rules.len(), 1);
        // Must emit NO general `pass in quick` rules (never bypasses host pf.conf
        // or leaks peer gateway DNS), allows `tagged netavark-rdr` outbound before
        // `block out`, and blocks `<isolated>` in BOTH directions.
        assert_eq!(
            spec.filter_rules,
            vec![
                FilterRule {
                    action: FilterAction::Pass,
                    direction: Direction::Out,
                    ifname: "nvtest0".into(),
                    family: Family::Inet,
                    src: Endpoint::Any,
                    dst: Endpoint::Any,
                    tagged: Some(RDR_TAG.into()),
                },
                FilterRule {
                    action: FilterAction::Block,
                    direction: Direction::In,
                    ifname: "nvtest0".into(),
                    family: Family::Inet,
                    src: Endpoint::Any,
                    dst: iso_ep.clone(),
                    tagged: None,
                },
                FilterRule {
                    action: FilterAction::Block,
                    direction: Direction::Out,
                    ifname: "nvtest0".into(),
                    family: Family::Inet,
                    src: iso_ep.clone(),
                    dst: Endpoint::Any,
                    tagged: None,
                },
                FilterRule {
                    action: FilterAction::Pass,
                    direction: Direction::Out,
                    ifname: "nvtest0".into(),
                    family: Family::Inet6,
                    src: Endpoint::Any,
                    dst: Endpoint::Any,
                    tagged: Some(RDR_TAG.into()),
                },
                FilterRule {
                    action: FilterAction::Block,
                    direction: Direction::In,
                    ifname: "nvtest0".into(),
                    family: Family::Inet6,
                    src: Endpoint::Any,
                    dst: iso_ep.clone(),
                    tagged: None,
                },
                FilterRule {
                    action: FilterAction::Block,
                    direction: Direction::Out,
                    ifname: "nvtest0".into(),
                    family: Family::Inet6,
                    src: iso_ep,
                    dst: Endpoint::Any,
                    tagged: None,
                },
            ]
        );

        let setup = SetupNetwork {
            isolation: IsolateOption::Normal,
            ..setup
        };
        assert_eq!(
            network_spec(&setup, std::slice::from_ref(&setup), Some("re0"), None),
            spec
        );

        let setup = SetupNetwork {
            internal: true,
            subnets: Some(vec![
                "10.89.0.0/24".parse().unwrap(),
                "fd00:89::/64".parse().unwrap(),
            ]),
            ..setup
        };
        let not_onlink = Endpoint::Table {
            name: "onlink".into(),
            negated: true,
        };
        let internal_spec = network_spec(
            &setup,
            std::slice::from_ref(&setup),
            Some("re0"),
            Some("re0"),
        );
        assert_eq!(
            internal_spec.table,
            Some((
                "onlink",
                vec![
                    "10.89.0.0/24".parse().unwrap(),
                    "::/128".parse().unwrap(),
                    "fd00:89::/64".parse().unwrap(),
                    "fe80::/10".parse().unwrap(),
                    "ff02::/16".parse().unwrap(),
                ]
            ))
        );
        assert!(internal_spec.nat_rules.is_empty());
        assert!(
            internal_spec
                .filter_rules
                .iter()
                .all(|r| r.action == FilterAction::Block),
            "internal networks must emit only block rules"
        );
        assert_eq!(
            internal_spec.filter_rules,
            vec![
                FilterRule {
                    action: FilterAction::Block,
                    direction: Direction::In,
                    ifname: "nvtest0".into(),
                    family: Family::Inet,
                    src: not_onlink.clone(),
                    dst: Endpoint::Any,
                    tagged: None,
                },
                FilterRule {
                    action: FilterAction::Block,
                    direction: Direction::In,
                    ifname: "nvtest0".into(),
                    family: Family::Inet,
                    src: Endpoint::Any,
                    dst: not_onlink.clone(),
                    tagged: None,
                },
                FilterRule {
                    action: FilterAction::Block,
                    direction: Direction::Out,
                    ifname: "nvtest0".into(),
                    family: Family::Inet,
                    src: not_onlink.clone(),
                    dst: Endpoint::Any,
                    tagged: None,
                },
                FilterRule {
                    action: FilterAction::Block,
                    direction: Direction::Out,
                    ifname: "nvtest0".into(),
                    family: Family::Inet,
                    src: Endpoint::Any,
                    dst: not_onlink.clone(),
                    tagged: None,
                },
                FilterRule {
                    action: FilterAction::Block,
                    direction: Direction::In,
                    ifname: "nvtest0".into(),
                    family: Family::Inet6,
                    src: not_onlink.clone(),
                    dst: Endpoint::Any,
                    tagged: None,
                },
                FilterRule {
                    action: FilterAction::Block,
                    direction: Direction::In,
                    ifname: "nvtest0".into(),
                    family: Family::Inet6,
                    src: Endpoint::Any,
                    dst: not_onlink.clone(),
                    tagged: None,
                },
                FilterRule {
                    action: FilterAction::Block,
                    direction: Direction::Out,
                    ifname: "nvtest0".into(),
                    family: Family::Inet6,
                    src: not_onlink.clone(),
                    dst: Endpoint::Any,
                    tagged: None,
                },
                FilterRule {
                    action: FilterAction::Block,
                    direction: Direction::Out,
                    ifname: "nvtest0".into(),
                    family: Family::Inet6,
                    src: Endpoint::Any,
                    dst: not_onlink,
                    tagged: None,
                },
            ]
        );
    }

    #[test]
    fn isolation_peer_tables() {
        let all = vec![
            net(
                "strict_a",
                vec!["10.89.1.0/24", "fd00:1::/64"],
                IsolateOption::Strict,
                false,
            ),
            net(
                "strict_b",
                vec!["10.89.2.0/24"],
                IsolateOption::Strict,
                false,
            ),
            net(
                "normal",
                vec!["10.89.3.0/24", "fd00:3::/64"],
                IsolateOption::Normal,
                false,
            ),
            net("open", vec!["10.89.4.0/24"], IsolateOption::Never, false),
            net("int", vec!["10.89.5.0/24"], IsolateOption::Strict, true),
        ];

        let strict_spec = network_spec(&all[0], &all, Some("re0"), Some("re0"));
        assert_eq!(
            strict_spec.table,
            Some((
                "isolated",
                vec![
                    "10.89.2.0/24".parse().unwrap(),
                    "10.89.3.0/24".parse().unwrap(),
                    "10.89.4.0/24".parse().unwrap(),
                    "10.89.5.0/24".parse().unwrap(),
                    "fd00:3::/64".parse().unwrap(),
                ]
            ))
        );
        assert_eq!(strict_spec.nat_rules.len(), 2);
        assert_eq!(strict_spec.filter_rules.len(), 6);

        let normal_spec = network_spec(&all[2], &all, Some("re0"), Some("re0"));
        assert_eq!(
            normal_spec.table,
            Some((
                "isolated",
                vec![
                    "10.89.1.0/24".parse().unwrap(),
                    "10.89.2.0/24".parse().unwrap(),
                    "10.89.5.0/24".parse().unwrap(),
                    "fd00:1::/64".parse().unwrap(),
                ]
            ))
        );

        assert!(!peer_needs_reload(&all[2], &all[3]));
        assert!(peer_needs_reload(&all[0], &all[3]));
        assert!(peer_needs_reload(&all[2], &all[1]));
        assert!(!peer_needs_reload(&all[3], &all[0]));
        assert!(!peer_needs_reload(&all[4], &all[0]));
    }

    #[test]
    fn container_port_rules() {
        let mappings = Some(vec![
            mapping("", 18080, 8000, "tcp", 1),
            mapping("192.168.86.5", 2000, 3000, "udp,tcp", 11),
            mapping("::1", 7, 7, "tcp", 1),
        ]);
        let dns = vec![
            IpAddr::V4(Ipv4Addr::new(10, 89, 0, 1)),
            "fd00:89::1".parse().unwrap(),
        ];
        let setup = PortForwardConfig {
            container_id: "0123456789abcdef".into(),
            network_id: "id".into(),
            port_mappings: &mappings,
            network_name: "nvtest".into(),
            network_hash_name: "hash".into(),
            container_ip_v4: Some("10.89.0.2".parse().unwrap()),
            subnet_v4: Some("10.89.0.0/24".parse().unwrap()),
            container_ip_v6: None,
            subnet_v6: None,
            dns_port: 5353,
            dns_server_ips: &dns,
            internal: false,
            snat_all: false,
        };
        let bridge = |_: &IpNet| Some("nvtest0".to_string());
        let dns_rules = dns_spec(&setup);
        // Only IPv4 DNS rules are emitted (container_ip_v6 is None), scoped to container_ip_v4.
        assert_eq!(dns_rules.rdr_rules.len(), 2);
        assert_eq!(
            dns_rules.rdr_rules[0].src,
            Endpoint::Addr("10.89.0.2".parse().unwrap())
        );
        assert_eq!(dns_rules.rdr_rules[0].proto, Proto::Tcp);
        assert_eq!(dns_rules.rdr_rules[0].dst_port, PortSpec::Single(53));
        assert_eq!(dns_rules.rdr_rules[0].target_port, PortSpec::Single(5353));
        assert_eq!(
            dns_rules.rdr_rules[1].src,
            Endpoint::Addr("10.89.0.2".parse().unwrap())
        );
        assert_eq!(dns_rules.rdr_rules[1].proto, Proto::Udp);

        let spec = container_spec(&setup, &bridge).unwrap();
        // 1 single port rdr + 2 range rdrs (udp, tcp) = 3
        assert_eq!(spec.rdr_rules.len(), 3);
        assert_eq!(spec.rdr_rules[0].ifname, None);
        assert_eq!(spec.rdr_rules[0].dst, Endpoint::DynIface("self".into()));
        assert_eq!(spec.rdr_rules[0].tag.as_deref(), Some(RDR_TAG));
        assert_eq!(spec.rdr_rules[1].dst_port, PortSpec::Range(2000, 2010));
        assert_eq!(spec.rdr_rules[1].target_port, PortSpec::Range(3000, 3010));
        // 3 port mappings (18080/tcp, 2000:2010/udp, 2000:2010/tcp) x 2 hairpin sources = 6 NATs
        assert_eq!(spec.nat_rules.len(), 6);
        assert_eq!(spec.nat_rules[0].src, Endpoint::DynIface("lo0".into()));
        assert_eq!(
            spec.nat_rules[1].src,
            Endpoint::Subnet {
                net: "10.89.0.0/24".parse().unwrap(),
                negated: false,
            }
        );
        assert_eq!(
            spec.filter_rules,
            vec![FilterRule {
                action: FilterAction::Pass,
                direction: Direction::Out,
                ifname: "nvtest0".into(),
                family: Family::Inet,
                src: Endpoint::Any,
                dst: Endpoint::Addr("10.89.0.2".parse().unwrap()),
                tagged: Some(RDR_TAG.into()),
            }]
        );
        assert_eq!(
            container_anchor("0000000000000", "0123456789abcdef"),
            "netavark/0000000000000-0123456789ab"
        );
        assert_eq!(
            dns_anchor("FFFFFFFFFFFFF", "0123456789abcdef"),
            "netavark/00-FFFFFFFFFFFFF-0123456789ab"
        );
        // DNS redirect anchors must always sort strictly before container anchors.
        assert!(
            dns_anchor("FFFFFFFFFFFFF", "ffffffffffff")
                < container_anchor("0000000000000", "000000000000")
        );
    }

    #[test]
    fn container_port_rules_snat_all() {
        let mappings = Some(vec![
            mapping("", 18080, 8000, "tcp", 1),
            mapping("", 2000, 3000, "udp", 11),
        ]);
        let dns = vec![];
        let setup = PortForwardConfig {
            container_id: "0123456789abcdef".into(),
            network_id: "id".into(),
            port_mappings: &mappings,
            network_name: "nvtest".into(),
            network_hash_name: "hash".into(),
            container_ip_v4: Some("10.89.0.2".parse().unwrap()),
            subnet_v4: Some("10.89.0.0/24".parse().unwrap()),
            container_ip_v6: Some("fd00:89::2".parse().unwrap()),
            subnet_v6: Some("fd00:89::/64".parse().unwrap()),
            dns_port: 53,
            dns_server_ips: &dns,
            internal: false,
            snat_all: true,
        };
        let bridge = |_: &IpNet| Some("nvtest0".to_string());
        let spec = container_spec(&setup, &bridge).unwrap();
        assert_eq!(spec.rdr_rules.len(), 4);
        assert_eq!(spec.nat_rules.len(), 4);
        assert!(spec.nat_rules.iter().all(|n| n.src == Endpoint::Any));
        assert_eq!(spec.filter_rules.len(), 2);
        assert_eq!(spec.filter_rules[0].family, Family::Inet);
        assert_eq!(spec.filter_rules[1].family, Family::Inet6);
    }

    #[test]
    fn container_port_rules_dual_stack_v4_only_mapping() {
        let dns = vec![];
        let mk_setup = |port_mappings: &'static Option<Vec<PortMapping>>| PortForwardConfig {
            container_id: "0123456789abcdef".into(),
            network_id: "id".into(),
            port_mappings,
            network_name: "nvtest".into(),
            network_hash_name: "hash".into(),
            container_ip_v4: Some("10.89.0.2".parse().unwrap()),
            subnet_v4: Some("10.89.0.0/24".parse().unwrap()),
            container_ip_v6: Some("fd00:89::2".parse().unwrap()),
            subnet_v6: Some("fd00:89::/64".parse().unwrap()),
            dns_port: 53,
            dns_server_ips: &dns,
            internal: false,
            snat_all: false,
        };
        let bridge = |_: &IpNet| Some("nvtest0".to_string());

        let mappings = Box::leak(Box::new(Some(vec![mapping(
            "127.0.0.1",
            18080,
            8000,
            "tcp",
            1,
        )])));
        let spec = container_spec(&mk_setup(mappings), &bridge).unwrap();
        assert_eq!(spec.rdr_rules.len(), 1);
        assert_eq!(spec.rdr_rules[0].ifname.as_deref(), Some("lo0"));
        assert_eq!(spec.nat_rules.len(), 2);
        assert_eq!(spec.filter_rules.len(), 1);
        assert_eq!(spec.filter_rules[0].family, Family::Inet);

        // 0.0.0.0 must publish on IPv4 only; :: must publish on IPv6 only.
        let v4_wild = Box::leak(Box::new(Some(vec![mapping(
            "0.0.0.0", 18080, 8000, "tcp", 1,
        )])));
        let spec_v4 = container_spec(&mk_setup(v4_wild), &bridge).unwrap();
        assert_eq!(spec_v4.rdr_rules.len(), 1);
        assert_eq!(spec_v4.rdr_rules[0].family, Family::Inet);
        assert_eq!(spec_v4.rdr_rules[0].ifname, None);

        let v6_wild = Box::leak(Box::new(Some(vec![mapping("::", 18080, 8000, "tcp", 1)])));
        let spec_v6 = container_spec(&mk_setup(v6_wild), &bridge).unwrap();
        assert_eq!(spec_v6.rdr_rules.len(), 1);
        assert_eq!(spec_v6.rdr_rules[0].family, Family::Inet6);
        assert_eq!(spec_v6.rdr_rules[0].ifname, None);

        // Loopback ::1 must bind strictly to lo0.
        let v6_lo = Box::leak(Box::new(Some(vec![mapping("::1", 18080, 8000, "tcp", 1)])));
        let spec_v6_lo = container_spec(&mk_setup(v6_lo), &bridge).unwrap();
        assert_eq!(spec_v6_lo.rdr_rules.len(), 1);
        assert_eq!(spec_v6_lo.rdr_rules[0].family, Family::Inet6);
        assert_eq!(spec_v6_lo.rdr_rules[0].ifname.as_deref(), Some("lo0"));

        // SCTP requires matching host and container ports on FreeBSD pf.
        let sctp_same = Box::leak(Box::new(Some(vec![mapping("", 9090, 9090, "sctp", 1)])));
        assert!(container_spec(&mk_setup(sctp_same), &bridge).is_ok());

        let sctp_remap = Box::leak(Box::new(Some(vec![mapping("", 19090, 9090, "sctp", 1)])));
        assert!(container_spec(&mk_setup(sctp_remap), &bridge).is_err());
    }

    fn assert_spec_builds(spec: &AnchorSpec) {
        let anchor = "netavark/test";
        for nat in &spec.nat_rules {
            build_nat_rule(nat, anchor)
                .expect("build_nat_rule")
                .build()
                .expect("nat RuleBuilder::build");
        }
        for rdr in &spec.rdr_rules {
            build_rdr_rule(rdr, anchor)
                .expect("build_rdr_rule")
                .build()
                .expect("rdr RuleBuilder::build");
        }
        for filter in &spec.filter_rules {
            build_filter_rule(filter, anchor)
                .expect("build_filter_rule")
                .build()
                .expect("filter RuleBuilder::build");
        }
    }

    #[test]
    fn port_spec_overflow_rejected() {
        assert_eq!(port_spec(65535, 1).unwrap(), PortSpec::Single(65535));
        assert_eq!(port_spec(65534, 2).unwrap(), PortSpec::Range(65534, 65535));
        assert!(port_spec(65535, 2).is_err());
        assert!(port_spec(65530, 10).is_err());
    }

    #[test]
    fn built_rules_validate_in_libpfctl() {
        let net_a = SetupNetwork {
            outbound_addr6: Some("2001:db8::5".parse().unwrap()),
            ..net(
                "strict_a",
                vec!["10.89.1.0/24", "fd00:1::/64"],
                IsolateOption::Strict,
                false,
            )
        };
        let net_b = SetupNetwork {
            outbound_addr4: Some(Ipv4Addr::new(192, 168, 86, 5)),
            ..net("open", vec!["10.89.2.0/24"], IsolateOption::Never, false)
        };
        let net_int = net(
            "int",
            vec!["10.89.3.0/24", "fd00:3::/64"],
            IsolateOption::Strict,
            true,
        );
        let all = vec![net_a, net_b, net_int];
        for s in &all {
            assert_spec_builds(&network_spec(s, &all, Some("re0"), Some("re0")));
        }

        let mappings = Some(vec![
            mapping("", 18080, 8000, "tcp", 1),
            mapping("0.0.0.0", 18081, 8001, "tcp", 1),
            mapping("127.0.0.1", 18082, 8002, "tcp", 1),
            mapping("192.168.86.5", 2000, 3000, "udp,tcp", 11),
            mapping("::1", 8443, 443, "tcp", 1),
            mapping("", 9090, 9090, "sctp", 1),
        ]);
        let dns = vec!["10.89.1.1".parse().unwrap(), "fd00:1::1".parse().unwrap()];
        for snat_all in [false, true] {
            let setup = PortForwardConfig {
                container_id: "0123456789abcdef".into(),
                network_id: "id".into(),
                port_mappings: &mappings,
                network_name: "strict_a".into(),
                network_hash_name: "hash".into(),
                container_ip_v4: Some("10.89.1.2".parse().unwrap()),
                subnet_v4: Some("10.89.1.0/24".parse().unwrap()),
                container_ip_v6: Some("fd00:1::2".parse().unwrap()),
                subnet_v6: Some("fd00:1::/64".parse().unwrap()),
                dns_port: 5353,
                dns_server_ips: &dns,
                internal: false,
                snat_all,
            };
            let bridge = |_: &IpNet| Some("nvtest0".to_string());
            assert_spec_builds(&dns_spec(&setup));
            let spec = container_spec(&setup, &bridge).unwrap();
            assert_spec_builds(&spec);
        }
    }

    /// Privileged kernel test: commits real NAT, RDR, filter, and `<isolated>`
    /// table transactions into `/dev/pf` on `lo0` and flushes them cleanly.
    #[test]
    #[ignore = "requires root and an active /dev/pf device"]
    fn kernel_pf_anchor_roundtrip() {
        struct AnchorCleanup<'a> {
            pf: &'a Pfctl,
            anchors: Vec<String>,
        }
        impl Drop for AnchorCleanup<'_> {
            fn drop(&mut self) {
                for a in &self.anchors {
                    let _ = flush_anchor(self.pf, a);
                }
            }
        }

        let pf = Pfctl::open().expect("open /dev/pf");
        let pid = std::process::id();
        let net_anchor = format!("netavark/citest-net-{pid}");
        let iso_flush_anchor = format!("netavark/citest-iso-{pid}");
        let dns_anc = format!("netavark/00-citest-{pid}");
        let ctr_anchor = format!("netavark/citest-ctr-{pid}");
        let _guard = AnchorCleanup {
            pf: &pf,
            anchors: vec![
                net_anchor.clone(),
                iso_flush_anchor.clone(),
                dns_anc.clone(),
                ctr_anchor.clone(),
            ],
        };

        let mut net_a = net(
            "citest_a",
            vec!["10.254.1.0/24", "fd00:254:1::/64"],
            IsolateOption::Strict,
            false,
        );
        // Use a non-existent dummy interface name so live host traffic on `lo0`
        // is never affected while kernel transactions run.
        net_a.bridge_name = "nvci0".into();
        let mut net_b = net(
            "citest_b",
            vec!["10.254.2.0/24", "fd00:254:2::/64"],
            IsolateOption::Strict,
            false,
        );
        net_b.bridge_name = "nvci1".into();
        let all = vec![net_a, net_b];

        let isolated_spec = network_spec(&all[0], &all, Some("nvci0"), Some("nvci0"));
        replace_anchor(&pf, &net_anchor, &isolated_spec).expect("commit isolated network anchor");
        assert!(anchor_exists(&pf, &net_anchor).unwrap());

        // Exercise direct flush_anchor on an isolated network WITH `<isolated>`
        // still attached (without transitioning isolated -> open first).
        replace_anchor(&pf, &iso_flush_anchor, &isolated_spec)
            .expect("commit direct-flush isolated anchor");
        assert!(anchor_exists(&pf, &iso_flush_anchor).unwrap());
        flush_anchor(&pf, &iso_flush_anchor).expect("direct flush isolated anchor");

        // Transition isolated -> internal (`!<onlink>` negated table in kernel) -> open.
        let mut internal_net = net(
            "citest_a",
            vec!["10.254.1.0/24", "fd00:254:1::/64"],
            IsolateOption::Strict,
            true,
        );
        internal_net.bridge_name = "nvci0".into();
        let internal_spec = network_spec(
            &internal_net,
            std::slice::from_ref(&internal_net),
            Some("nvci0"),
            Some("nvci0"),
        );
        replace_anchor(&pf, &net_anchor, &internal_spec).expect("commit internal network anchor");

        let mut open_net = net(
            "citest_a",
            vec!["10.254.1.0/24", "fd00:254:1::/64"],
            IsolateOption::Never,
            false,
        );
        open_net.bridge_name = "nvci0".into();
        let open_spec = network_spec(
            &open_net,
            std::slice::from_ref(&open_net),
            Some("nvci0"),
            Some("nvci0"),
        );
        replace_anchor(&pf, &net_anchor, &open_spec).expect("commit open network anchor");

        let mappings = Some(vec![
            mapping("", 28080, 8080, "tcp", 1),
            mapping("0.0.0.0", 28081, 8081, "tcp", 1),
            mapping("127.0.0.1", 29000, 9000, "udp,tcp", 3),
            mapping("::1", 28443, 8443, "tcp", 1),
        ]);
        let dns = vec![
            "10.254.1.1".parse().unwrap(),
            "fd00:254:1::1".parse().unwrap(),
        ];
        for snat_all in [false, true] {
            let setup = PortForwardConfig {
                container_id: "0123456789abcdef".into(),
                network_id: "id".into(),
                port_mappings: &mappings,
                network_name: "citest_a".into(),
                network_hash_name: "citest".into(),
                container_ip_v4: Some("10.254.1.2".parse().unwrap()),
                subnet_v4: Some("10.254.1.0/24".parse().unwrap()),
                container_ip_v6: Some("fd00:254:1::2".parse().unwrap()),
                subnet_v6: Some("fd00:254:1::/64".parse().unwrap()),
                dns_port: 5353,
                dns_server_ips: &dns,
                internal: false,
                snat_all,
            };
            let bridge = |_: &IpNet| Some("nvci0".to_string());
            replace_anchor(&pf, &dns_anc, &dns_spec(&setup)).expect("commit dns anchor");
            assert!(anchor_exists(&pf, &dns_anc).unwrap());
            let ctr_spec = container_spec(&setup, &bridge).unwrap();
            replace_anchor(&pf, &ctr_anchor, &ctr_spec).expect("commit container anchor");
            assert!(anchor_exists(&pf, &ctr_anchor).unwrap());
        }

        // Exercise kernel state-kill ioctls for both IPv4 and IPv6 addresses.
        kill_container_states(&pf, "10.254.1.2".parse().unwrap());
        kill_container_states(&pf, "fd00:254:1::2".parse().unwrap());

        flush_anchor(&pf, &dns_anc).expect("flush dns anchor");
        flush_anchor(&pf, &ctr_anchor).expect("flush container anchor");
        flush_anchor(&pf, &net_anchor).expect("flush network anchor");
    }
}
