use std::net::{Ipv4Addr, Ipv6Addr};

#[cfg(target_os = "freebsd")]
use super::freebsd;
use super::netlink_socket::NETLINK_ROUTE;
use super::netns::NetnsRef;
#[cfg(not(target_os = "linux"))]
use crate::wrap;
use crate::{
    error::{NetavarkError, NetavarkResult},
    network::{
        constants,
        netlink::{expect_netlink_result, function, Namespace, NetlinkFamily, Socket},
    },
};
use log::info;
use netlink_packet_core::{NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL};
#[cfg(target_os = "linux")]
use netlink_packet_route::link::{AfSpecBridge, BridgeVlanInfo};
use netlink_packet_route::{
    address::AddressMessage,
    link::{
        BridgeVlanInfoFlags, InfoBridge, InfoData, InfoKind, LinkAttribute, LinkFlags, LinkInfo,
        LinkMessage,
    },
    route::{RouteAddress, RouteMessage, RouteProtocol, RouteScope, RouteType},
    AddressFamily, RouteNetlinkMessage,
};
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, AsRawFd};

// Route table ids. Linux keeps its routes in the main table (254). On FreeBSD
// a table is a FIB: the default FIB is 0 and the kernel takes the FIB from
// the RTA_TABLE attribute, so the u8 header slot is 0 for main and unspec.
#[cfg(target_os = "linux")]
const RT_TABLE_MAIN: u8 = libc::RT_TABLE_MAIN;
#[cfg(target_os = "linux")]
const RT_TABLE_UNSPEC: u8 = libc::RT_TABLE_UNSPEC;
#[cfg(target_os = "freebsd")]
const RT_TABLE_MAIN: u8 = 0;
#[cfg(target_os = "freebsd")]
const RT_TABLE_UNSPEC: u8 = 0;

#[derive(Clone)]
pub struct CreateLinkOptions<'fd> {
    pub name: String,
    kind: InfoKind,
    pub info_data: Option<InfoData>,
    pub mtu: u32,
    pub primary_index: u32,
    pub link: u32,
    pub mac: Vec<u8>,
    pub netns: Option<NetnsRef<'fd>>,
}

pub enum LinkID {
    ID(u32),
    Name(String),
}

pub enum Route {
    Ipv4 {
        dest: ipnet::Ipv4Net,
        gw: Option<Ipv4Addr>,
        metric: Option<u32>,
        route_type: RouteType,
    },
    Ipv6 {
        dest: ipnet::Ipv6Net,
        gw: Option<Ipv6Addr>,
        metric: Option<u32>,
        route_type: RouteType,
    },
}

impl std::fmt::Display for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (dest, gw, metric, rtype) = match self {
            Route::Ipv4 {
                dest,
                gw,
                metric,
                route_type,
            } => (
                dest.to_string(),
                gw.map(|g| g.to_string()),
                metric.unwrap_or(constants::DEFAULT_METRIC),
                route_type,
            ),
            Route::Ipv6 {
                dest,
                gw,
                metric,
                route_type,
            } => (
                dest.to_string(),
                gw.map(|g| g.to_string()),
                metric.unwrap_or(constants::DEFAULT_METRIC),
                route_type,
            ),
        };
        if let Some(gw) = gw {
            write!(f, "(dest: {dest}, gw: {gw}, metric {metric})")
        } else {
            write!(f, "({rtype:?} dest: {dest}, metric {metric})")
        }
    }
}

pub struct NetlinkRoute;

impl NetlinkFamily for NetlinkRoute {
    const PROTOCOL: isize = NETLINK_ROUTE;
    type Message = RouteNetlinkMessage;
}

impl<N: Namespace> Socket<NetlinkRoute, N> {
    pub fn get_link(&mut self, id: LinkID) -> NetavarkResult<LinkMessage> {
        let mut msg = LinkMessage::default();

        match id {
            LinkID::ID(id) => msg.header.index = id,
            LinkID::Name(name) => msg.attributes.push(LinkAttribute::IfName(name)),
        }

        let mut result = self.make_netlink_request(RouteNetlinkMessage::GetLink(msg), 0)?;
        expect_netlink_result!(result, 1);
        match result.remove(0) {
            RouteNetlinkMessage::NewLink(m) => Ok(m),
            m => Err(NetavarkError::Message(format!(
                "unexpected netlink message type: {}",
                m.message_type()
            ))),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn create_link(&mut self, options: CreateLinkOptions) -> NetavarkResult<()> {
        let mut msg = LinkMessage::default();
        parse_create_link_options(&mut msg, options);
        let result = self.make_netlink_request(
            RouteNetlinkMessage::NewLink(msg),
            NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE,
        )?;
        expect_netlink_result!(result, 0);

        Ok(())
    }

    /// FreeBSD's netlink creates clones only under the cloner's own name
    /// and cannot rename, so a bridge is created and renamed by ioctl.
    /// Veth pairs are epairs and are built by the bridge driver.
    #[cfg(not(target_os = "linux"))]
    pub fn create_link(&mut self, options: CreateLinkOptions) -> NetavarkResult<()> {
        if options.netns.is_some() {
            return Err(NetavarkError::msg(
                "creating a link inside a jail is not supported on FreeBSD",
            ));
        }
        match options.kind {
            InfoKind::Bridge => {
                let created = wrap!(freebsd::create_interface("bridge"), "create bridge")?;
                if let Err(e) = freebsd::rename_interface(&created, &options.name) {
                    let _ = freebsd::destroy_interface(&created);
                    return Err(NetavarkError::wrap(
                        format!("rename {created} to {}", options.name),
                        e.into(),
                    ));
                }
                if options.mtu != 0 {
                    self.set_mtu(LinkID::Name(options.name), options.mtu)?;
                }
                Ok(())
            }
            kind => Err(NetavarkError::msg(format!(
                "creating {kind:?} links is not supported on FreeBSD"
            ))),
        }
    }

    /// Modify a link. Linux has RTM_SETLINK for that; FreeBSD only handles
    /// RTM_NEWLINK, which modifies unless NLM_F_CREATE is set.
    #[cfg(target_os = "linux")]
    fn set_link(
        &mut self,
        msg: LinkMessage,
        flags: u16,
    ) -> NetavarkResult<Vec<RouteNetlinkMessage>> {
        self.make_netlink_request(RouteNetlinkMessage::SetLink(msg), flags)
    }

    /// FreeBSD also reads an empty change mask as "apply every flag", which
    /// would take the interface down on an MTU or MAC change, so a message
    /// that does not touch flags names one we never change.
    #[cfg(not(target_os = "linux"))]
    fn set_link(
        &mut self,
        mut msg: LinkMessage,
        flags: u16,
    ) -> NetavarkResult<Vec<RouteNetlinkMessage>> {
        if msg.header.change_mask.is_empty() {
            msg.header.change_mask = LinkFlags::Debug;
        }
        self.make_netlink_request(
            RouteNetlinkMessage::NewLink(msg),
            flags & !(NLM_F_CREATE | NLM_F_EXCL),
        )
    }

    pub fn set_link_name(&mut self, id: u32, name: String) -> NetavarkResult<()> {
        let mut msg = LinkMessage::default();
        msg.header.index = id;
        msg.attributes.push(LinkAttribute::IfName(name));
        let result = self.set_link(msg, NLM_F_ACK)?;
        expect_netlink_result!(result, 0);

        Ok(())
    }

    pub fn del_link(&mut self, id: LinkID) -> NetavarkResult<()> {
        let mut msg = LinkMessage::default();

        // FreeBSD's RTM_DELLINK goes by index only.
        #[cfg(not(target_os = "linux"))]
        let id = match id {
            LinkID::Name(name) => LinkID::ID(self.get_link(LinkID::Name(name))?.header.index),
            id => id,
        };

        match id {
            LinkID::ID(id) => msg.header.index = id,
            LinkID::Name(name) => msg.attributes.push(LinkAttribute::IfName(name)),
        }

        let result = self.make_netlink_request(RouteNetlinkMessage::DelLink(msg), NLM_F_ACK)?;
        expect_netlink_result!(result, 0);
        Ok(())
    }

    pub fn set_link_ns_pid(&mut self, link_id: u32, pid: u32) -> NetavarkResult<()> {
        let mut msg = LinkMessage::default();
        msg.header.index = link_id;
        msg.attributes.push(LinkAttribute::NetNsPid(pid));

        let result = self.set_link(msg, NLM_F_ACK)?;
        expect_netlink_result!(result, 0);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn set_link_ns(&mut self, link_id: u32, netns: NetnsRef<'_>) -> NetavarkResult<()> {
        let mut msg = LinkMessage::default();
        msg.header.index = link_id;
        msg.attributes
            .push(LinkAttribute::NetNsFd(netns.as_fd().as_raw_fd()));

        let result = self.set_link(msg, NLM_F_ACK)?;
        expect_netlink_result!(result, 0);
        Ok(())
    }

    /// Moving a link into a jail is an ioctl on FreeBSD (SIOCSIFVNET), not
    /// a netlink attribute. The link loses its addresses on the way.
    #[cfg(not(target_os = "linux"))]
    pub fn set_link_ns(&mut self, link_id: u32, netns: NetnsRef<'_>) -> NetavarkResult<()> {
        let name = wrap!(freebsd::interface_name(link_id), "interface name")?;
        wrap!(
            freebsd::move_to_jail(&name, netns.jid()),
            format!("move {name} into jail")
        )
    }

    /// set the vlan_filtering attribute on a bridge
    pub fn set_vlan_filtering(&mut self, link_id: u32, vlan_filtering: bool) -> NetavarkResult<()> {
        let mut msg = LinkMessage::default();
        msg.header.index = link_id;
        msg.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Bridge),
            LinkInfo::Data(InfoData::Bridge(vec![InfoBridge::VlanFiltering(
                vlan_filtering,
            )])),
        ]));

        // Now idea why this must use NewLink not SetLink, I strace'd ip route
        // and they use newlink and which setlink here it does not error but also does not set the setting.
        let result = self.make_netlink_request(RouteNetlinkMessage::NewLink(msg), NLM_F_ACK)?;
        expect_netlink_result!(result, 0);
        Ok(())
    }

    /// set the vlan id for an interface which is attached to the bridge with vlan_filtering
    /// Performs the equivalent of "bridge vlan add dev test vid <num> [flags]"
    #[cfg(target_os = "linux")]
    pub fn set_vlan_id(
        &mut self,
        link_id: u32,
        // vlan id
        vid: u16,
        // flags for the vlan config
        flags: BridgeVlanInfoFlags,
    ) -> NetavarkResult<()> {
        let mut msg = LinkMessage::default();
        msg.header.interface_family = AddressFamily::Bridge;
        // msg.header.link_layer_type = LinkLayerType::Netrom;
        msg.header.index = link_id;
        msg.attributes
            .push(LinkAttribute::AfSpecBridge(vec![AfSpecBridge::VlanInfo(
                BridgeVlanInfo { flags, vid },
            )]));

        let result = self.set_link(msg, NLM_F_ACK)?;
        expect_netlink_result!(result, 0);
        Ok(())
    }

    /// FreeBSD bridges have no netlink interface for vlan filtering.
    #[cfg(not(target_os = "linux"))]
    pub fn set_vlan_id(
        &mut self,
        _link_id: u32,
        _vid: u16,
        _flags: BridgeVlanInfoFlags,
    ) -> NetavarkResult<()> {
        Err(NetavarkError::msg(
            "bridge vlan filtering is not supported on this platform",
        ))
    }

    fn create_addr_msg(link_id: u32, addr: &ipnet::IpNet) -> AddressMessage {
        let mut msg = AddressMessage::default();
        msg.header.index = link_id;

        match addr {
            ipnet::IpNet::V4(v4) => {
                msg.header.family = AddressFamily::Inet;
                msg.attributes
                    .push(netlink_packet_route::address::AddressAttribute::Broadcast(
                        v4.broadcast(),
                    ));
            }
            ipnet::IpNet::V6(_) => {
                msg.header.family = AddressFamily::Inet6;
                // FreeBSD takes the lifetimes from IFA_CACHEINFO and uses 0
                // without it, which makes the address deprecated and expire
                // at once. Linux defaults to forever.
                #[cfg(target_os = "freebsd")]
                {
                    let mut forever = netlink_packet_route::address::CacheInfo::default();
                    forever.ifa_preferred = u32::MAX;
                    forever.ifa_valid = u32::MAX;
                    msg.attributes.push(
                        netlink_packet_route::address::AddressAttribute::CacheInfo(forever),
                    );
                }
            }
        };

        msg.header.prefix_len = addr.prefix_len();
        msg.attributes
            .push(netlink_packet_route::address::AddressAttribute::Local(
                addr.addr(),
            ));
        msg
    }

    pub fn add_addr(&mut self, link_id: u32, addr: &ipnet::IpNet) -> NetavarkResult<()> {
        let msg = Self::create_addr_msg(link_id, addr);
        let result = match self.make_netlink_request(
            RouteNetlinkMessage::NewAddress(msg),
            NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE,
        ) {
            Ok(result) => result,
            Err(err) => match err {
                // kernel returns EACCES when we try to add an ipv6 but ipv6 is disabled in the kernel
                NetavarkError::Netlink(ref e) if -e.raw_code() == libc::EACCES => match addr {
                    ipnet::IpNet::V6(_) => {
                        return Err(NetavarkError::wrap(
                            "failed to add ipv6 address, is ipv6 enabled in the kernel?",
                            err,
                        ));
                    }
                    _ => return Err(err),
                },
                err => return Err(err),
            },
        };
        expect_netlink_result!(result, 0);

        Ok(())
    }

    pub fn del_addr(&mut self, link_id: u32, addr: &ipnet::IpNet) -> NetavarkResult<()> {
        let msg = Self::create_addr_msg(link_id, addr);
        let result = self.make_netlink_request(RouteNetlinkMessage::DelAddress(msg), NLM_F_ACK)?;
        expect_netlink_result!(result, 0);

        Ok(())
    }

    fn create_route_msg(route: &Route) -> RouteMessage {
        let mut msg = RouteMessage::default();

        msg.header.table = RT_TABLE_MAIN;
        msg.header.protocol = RouteProtocol::Static;
        msg.header.scope = RouteScope::Universe;

        let (dest, dest_prefix, gateway, final_metric, rtype) = match route {
            Route::Ipv4 {
                dest,
                gw,
                metric,
                route_type,
            } => {
                msg.header.address_family = AddressFamily::Inet;
                (
                    RouteAddress::Inet(dest.addr()),
                    dest.prefix_len(),
                    gw.map(RouteAddress::Inet),
                    metric.unwrap_or(constants::DEFAULT_METRIC),
                    *route_type,
                )
            }
            Route::Ipv6 {
                dest,
                gw,
                metric,
                route_type,
            } => {
                msg.header.address_family = AddressFamily::Inet6;
                (
                    RouteAddress::Inet6(dest.addr()),
                    dest.prefix_len(),
                    gw.map(RouteAddress::Inet6),
                    metric.unwrap_or(constants::DEFAULT_METRIC),
                    *route_type,
                )
            }
        };

        msg.header.kind = rtype;
        msg.header.destination_prefix_length = dest_prefix;
        msg.attributes
            .push(netlink_packet_route::route::RouteAttribute::Destination(
                dest,
            ));

        if let Some(gw) = gateway {
            msg.attributes
                .push(netlink_packet_route::route::RouteAttribute::Gateway(gw));
            // FreeBSD batches gateway routes into its lookup tables every
            // 50 ms unless they are static (NL_RTA_RTFLAGS, RTF_STATIC);
            // without the flag the container's default route is unusable
            // for that long and its first packet fails with "Network is
            // unreachable".
            #[cfg(target_os = "freebsd")]
            {
                const NL_RTA_RTFLAGS: u16 = 14;
                const RTF_STATIC: u32 = 0x800;
                msg.attributes
                    .push(netlink_packet_route::route::RouteAttribute::Other(
                        netlink_packet_core::DefaultNla::new(
                            NL_RTA_RTFLAGS,
                            RTF_STATIC.to_ne_bytes().to_vec(),
                        ),
                    ));
            }
        }

        msg.attributes
            .push(netlink_packet_route::route::RouteAttribute::Priority(
                final_metric,
            ));
        msg
    }

    pub fn add_route(&mut self, route: &Route) -> NetavarkResult<()> {
        let msg = Self::create_route_msg(route);
        info!("Adding route {route}");

        let result = self
            .make_netlink_request(RouteNetlinkMessage::NewRoute(msg), NLM_F_ACK | NLM_F_CREATE)?;
        expect_netlink_result!(result, 0);

        Ok(())
    }

    pub fn del_route(&mut self, route: &Route) -> NetavarkResult<()> {
        let msg = Self::create_route_msg(route);
        info!("Deleting route {route}");

        let result = self.make_netlink_request(RouteNetlinkMessage::DelRoute(msg), NLM_F_ACK)?;
        expect_netlink_result!(result, 0);

        Ok(())
    }

    /// dump all routes, if no table id is specified the default main table is used.
    pub fn dump_routes(&mut self, table: Option<u32>) -> NetavarkResult<Vec<RouteMessage>> {
        let mut msg: RouteMessage = RouteMessage::default();

        msg.header.table = RT_TABLE_UNSPEC;
        msg.header.protocol = RouteProtocol::Unspec;
        msg.header.scope = RouteScope::Universe;
        msg.header.kind = RouteType::Unicast;

        msg.attributes
            .push(netlink_packet_route::route::RouteAttribute::Table(
                // default to the main table instead of dumping all tables
                table.unwrap_or(RT_TABLE_MAIN.into()),
            ));

        let results = self.make_netlink_request(RouteNetlinkMessage::GetRoute(msg), NLM_F_DUMP)?;

        let mut routes = Vec::with_capacity(results.len());

        for res in results {
            match res {
                RouteNetlinkMessage::NewRoute(m) => routes.push(m),
                m => {
                    return Err(NetavarkError::Message(format!(
                        "unexpected netlink message type: {}",
                        m.message_type()
                    )))
                }
            };
        }
        Ok(routes)
    }

    pub fn dump_links(
        &mut self,
        nlas: &mut Vec<LinkAttribute>,
    ) -> NetavarkResult<Vec<LinkMessage>> {
        let mut msg = LinkMessage::default();
        msg.attributes.append(nlas);

        let results = self.make_netlink_request(RouteNetlinkMessage::GetLink(msg), NLM_F_DUMP)?;

        let mut links = Vec::with_capacity(results.len());

        for res in results {
            match res {
                RouteNetlinkMessage::NewLink(m) => links.push(m),
                m => {
                    return Err(NetavarkError::Message(format!(
                        "unexpected netlink message type: {}",
                        m.message_type()
                    )))
                }
            };
        }
        Ok(links)
    }

    // If filtering options are supplied, then only the ip addresses satisfying the filter are returned. Otherwise all ip addresses of all interfaces are returned
    pub fn dump_addresses(
        &mut self,
        interface_id_filter: Option<u32>,
    ) -> NetavarkResult<Vec<AddressMessage>> {
        let mut msg = AddressMessage::default();

        if let Some(id) = interface_id_filter {
            msg.header.index = id;
        }

        let results =
            self.make_netlink_request(RouteNetlinkMessage::GetAddress(msg), NLM_F_DUMP)?;

        let mut addresses = Vec::with_capacity(results.len());

        for res in results {
            match res {
                RouteNetlinkMessage::NewAddress(m) => addresses.push(m),
                m => {
                    return Err(NetavarkError::Message(format!(
                        "unexpected netlink message type: {}",
                        m.message_type()
                    )))
                }
            };
        }
        Ok(addresses)
    }

    pub fn set_up(&mut self, id: LinkID) -> NetavarkResult<()> {
        let mut msg = LinkMessage::default();

        match id {
            LinkID::ID(id) => msg.header.index = id,
            LinkID::Name(name) => msg.attributes.push(LinkAttribute::IfName(name)),
        }

        msg.header.flags = LinkFlags::Up;
        msg.header.change_mask = LinkFlags::Up;

        let result = self.set_link(msg, NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE)?;
        expect_netlink_result!(result, 0);

        Ok(())
    }

    pub fn set_mtu(&mut self, id: LinkID, mtu: u32) -> NetavarkResult<()> {
        let mut msg = LinkMessage::default();

        match id {
            LinkID::ID(id) => msg.header.index = id,
            LinkID::Name(name) => msg.attributes.push(LinkAttribute::IfName(name)),
        }
        msg.attributes.push(LinkAttribute::Mtu(mtu));

        let result = self.set_link(msg, NLM_F_ACK)?;
        expect_netlink_result!(result, 0);

        Ok(())
    }

    pub fn set_mac_address(&mut self, id: LinkID, mac: Vec<u8>) -> NetavarkResult<()> {
        let mut msg = LinkMessage::default();

        match id {
            LinkID::ID(id) => msg.header.index = id,
            LinkID::Name(name) => msg.attributes.push(LinkAttribute::IfName(name)),
        }

        msg.attributes.push(LinkAttribute::Address(mac));

        let result = self.set_link(msg, NLM_F_ACK)?;
        expect_netlink_result!(result, 0);

        Ok(())
    }
}

impl CreateLinkOptions<'_> {
    pub fn new(name: String, kind: InfoKind) -> Self {
        CreateLinkOptions {
            name,
            kind,
            info_data: None,
            mtu: 0,
            primary_index: 0,
            link: 0,
            mac: vec![],
            netns: None,
        }
    }
}

pub fn parse_create_link_options(msg: &mut LinkMessage, options: CreateLinkOptions) {
    // add link specific data
    let mut link_info_nlas = vec![LinkInfo::Kind(options.kind)];
    if let Some(data) = options.info_data {
        link_info_nlas.push(LinkInfo::Data(data));
    }
    msg.attributes.push(LinkAttribute::LinkInfo(link_info_nlas));

    // add name
    if !options.name.is_empty() {
        msg.attributes.push(LinkAttribute::IfName(options.name));
    }

    // add mtu
    if options.mtu != 0 {
        msg.attributes.push(LinkAttribute::Mtu(options.mtu));
    }

    // add mac address
    if !options.mac.is_empty() {
        msg.attributes.push(LinkAttribute::Address(options.mac));
    }

    // add primary device
    if options.primary_index != 0 {
        msg.attributes
            .push(LinkAttribute::Controller(options.primary_index));
    }

    // add link device
    if options.link != 0 {
        msg.attributes.push(LinkAttribute::Link(options.link));
    }

    // add netnsfd
    #[cfg(target_os = "linux")]
    if let Some(netns) = options.netns {
        msg.attributes
            .push(LinkAttribute::NetNsFd(netns.as_raw_fd()));
    }
}
