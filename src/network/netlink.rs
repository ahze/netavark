use std::marker::PhantomData;

use crate::{
    error::{ErrorWrap, NetavarkError, NetavarkResult},
    wrap,
};
use log::trace;
use netlink_packet_core::{
    NetlinkBuffer, NetlinkDeserializable, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    NetlinkSerializable, NLMSG_DONE, NLMSG_ERROR, NLM_F_DUMP, NLM_F_REQUEST,
};

use super::netlink_socket::{Socket as RawSocket, SocketAddr};

pub trait NetlinkFamily {
    const PROTOCOL: isize;
    type Message;
}

const NLMSG_GOODSIZE: usize = 8192;

/// Marker trait for the Socket so we know it refers to either HostNs or ContainerNs.
pub trait Namespace {}
pub struct HostNs;
pub struct ContainerNs;
impl Namespace for HostNs {}
impl Namespace for ContainerNs {}
pub struct Socket<P: NetlinkFamily, N: Namespace = HostNs> {
    socket: RawSocket,
    sequence_number: u32,
    ///  buffer size for reading netlink messages, see NLMSG_GOODSIZE in the kernel
    buffer: [u8; NLMSG_GOODSIZE],
    _protocol: PhantomData<P>,

    /// Marker for host or container namespace, allows functions to specify which netns
    /// socket they need which then gets enforced at compile time without any runtime overhead.
    _namespace: PhantomData<N>,
}

/// get the function name of the currently executed function
/// taken from https://stackoverflow.com/a/63904992
macro_rules! function {
    () => {{
        fn f() {}
        fn type_name_of<T>(_: T) -> &'static str {
            std::any::type_name::<T>()
        }
        let name = type_name_of(f);

        // Find and cut the rest of the path
        match &name[..name.len() - 3].rfind(':') {
            Some(pos) => &name[pos + 1..name.len() - 3],
            None => &name[..name.len() - 3],
        }
    }};
}
pub(crate) use function;

macro_rules! expect_netlink_result {
    ($result:expr, $count:expr) => {
        if $result.len() != $count {
            return Err(NetavarkError::msg(format!(
                "{}: unexpected netlink result (got {} result(s), want {})",
                function!(),
                $result.len(),
                $count
            )));
        }
    };
}
pub(crate) use expect_netlink_result;

impl<P, N> Socket<P, N>
where
    P: NetlinkFamily,
    N: Namespace,
{
    pub fn new() -> NetavarkResult<Socket<P, N>> {
        Self::from_raw(wrap!(RawSocket::new(P::PROTOCOL), "open")?)
    }

    /// Finish setting up a socket that was opened elsewhere, for example
    /// inside a FreeBSD jail.
    pub(crate) fn from_raw(mut socket: RawSocket) -> NetavarkResult<Socket<P, N>> {
        let addr = &SocketAddr::new(0, 0);
        // Needs to be enabled for dump filtering to work. FreeBSD filters
        // dumps without it, and its strict mode also rejects the header
        // flags a link modification carries, so it stays off there.
        #[cfg(target_os = "linux")]
        socket.set_netlink_get_strict_chk(true)?;
        wrap!(socket.bind(addr), "bind")?;
        wrap!(socket.connect(addr), "connect")?;

        Ok(Socket {
            socket,
            sequence_number: 0,
            buffer: [0; 8192],
            _protocol: PhantomData,
            _namespace: PhantomData,
        })
    }

    fn send(&mut self, msg: P::Message, flags: u16) -> NetavarkResult<()>
    where
        P::Message: NetlinkSerializable + std::fmt::Debug,
        NetlinkPayload<P::Message>: From<P::Message>,
    {
        let mut packet = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::from(msg));
        packet.header.flags = NLM_F_REQUEST | flags;
        packet.header.sequence_number = {
            self.sequence_number += 1;
            self.sequence_number
        };
        packet.finalize();

        let len = packet.buffer_len();
        let buffer = self.buffer.get_mut(..len).ok_or_else(|| {
            NetavarkError::msg(format!(
                "netlink request size {len} to large for buffer with len {}",
                NLMSG_GOODSIZE
            ))
        })?;

        packet.serialize(buffer);
        trace!("send netlink packet: {packet:?}");

        self.socket.send(buffer, 0)?;
        Ok(())
    }

    fn recv(&mut self, multi: bool) -> NetavarkResult<Vec<P::Message>>
    where
        P::Message: NetlinkDeserializable + std::fmt::Debug,
    {
        match self.recv_inner(multi) {
            Ok(result) => Ok(result),
            Err(e) => {
                if multi {
                    self.drain_dump()?;
                }
                Err(e)
            }
        }
    }

    fn recv_inner(&mut self, multi: bool) -> NetavarkResult<Vec<P::Message>>
    where
        P::Message: NetlinkDeserializable + std::fmt::Debug,
    {
        let mut result = Vec::new();

        // if multi is set we expect a multi part message
        loop {
            let size = wrap!(
                self.socket.recv(&mut &mut self.buffer[..], 0),
                "recv from netlink"
            )?;

            // only use the amount of bytes we actually read
            let mut buffer = &self.buffer[..size];

            loop {
                #[cfg(not(target_os = "linux"))]
                let orig_len = NetlinkBuffer::new_checked(buffer)
                    .map_err(|e| {
                        NetavarkError::Message(format!(
                            "failed to deserialize netlink message: {e}",
                        ))
                    })?
                    .length() as usize;
                #[cfg(not(target_os = "linux"))]
                let pkt_cow = strip_freebsd_nlas(&buffer[..orig_len]);
                #[cfg(not(target_os = "linux"))]
                let pkt_bytes: &[u8] = &pkt_cow;
                #[cfg(target_os = "linux")]
                let pkt_bytes: &[u8] = buffer;

                let rx_packet: NetlinkMessage<P::Message> = NetlinkMessage::deserialize(pkt_bytes)
                    .map_err(|e| {
                        NetavarkError::Message(format!(
                            "failed to deserialize netlink message: {e}",
                        ))
                    })?;
                trace!("read netlink packet: {rx_packet:?}");

                if rx_packet.header.sequence_number != self.sequence_number {
                    return Err(NetavarkError::msg(format!(
                        "netlink: sequence_number out of sync (got {}, want {})",
                        rx_packet.header.sequence_number, self.sequence_number,
                    )));
                }

                match rx_packet.payload {
                    NetlinkPayload::Done(_) => return Ok(result),
                    NetlinkPayload::Error(e) => {
                        let e = normalize_errno(e);
                        if e.code.is_some() {
                            return Err(e.into());
                        }
                        return Ok(result);
                    }
                    NetlinkPayload::Noop => {
                        return Err(NetavarkError::msg(
                            "unimplemented netlink message type NOOP",
                        ))
                    }
                    NetlinkPayload::Overrun(_) => {
                        return Err(NetavarkError::msg(
                            "unimplemented netlink message type OVERRUN",
                        ))
                    }
                    NetlinkPayload::InnerMessage(msg) => {
                        result.push(msg);
                        if !multi {
                            return Ok(result);
                        }
                    }
                    _ => {}
                };

                #[cfg(target_os = "linux")]
                let len = rx_packet.header.length as usize;
                #[cfg(not(target_os = "linux"))]
                let len = ((orig_len + 3) & !3).min(buffer.len());
                if buffer.len() == len || len == 0 {
                    break;
                }
                // move the buffer to the next message
                buffer = &buffer[len..];
            }
        }
    }

    /// Drain the rest of a multi-part reply after an error, so the next request
    /// doesn't read this one's left over messages.
    fn drain_dump(&mut self) -> NetavarkResult<()> {
        loop {
            let size = wrap!(
                self.socket.recv(&mut &mut self.buffer[..], 0),
                "recv from netlink (drain)"
            )?;
            match scan_for_dump_end(&self.buffer[..size]) {
                Ok(true) => return Ok(()),
                Ok(false) => continue,
                Err(_) => return self.drain_best_effort(),
            }
        }
    }

    fn drain_best_effort(&mut self) -> NetavarkResult<()> {
        loop {
            match self
                .socket
                .recv(&mut &mut self.buffer[..], libc::MSG_DONTWAIT)
            {
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) => {
                    return Err(NetavarkError::wrap(
                        "recv from netlink (best effort drain)",
                        e.into(),
                    ))
                }
            }
        }
    }

    pub fn make_netlink_request(
        &mut self,
        msg: P::Message,
        flags: u16,
    ) -> NetavarkResult<Vec<P::Message>>
    where
        P::Message: NetlinkSerializable + NetlinkDeserializable + std::fmt::Debug,
        NetlinkPayload<P::Message>: From<P::Message>,
    {
        self.send(msg, flags).wrap("send to netlink")?;
        self.recv(flags & NLM_F_DUMP == NLM_F_DUMP)
    }
}

/// Scan a buffer of netlink message headers for the end of a dump
/// (NLMSG_DONE or NLMSG_ERROR). Returns true if found, false if the
/// buffer ran out first and the caller needs to read more.
/// Linux reports a netlink error as a negative errno; FreeBSD sends it
/// positive. Callers compare against the Linux convention.
#[cfg(target_os = "linux")]
fn normalize_errno(e: netlink_packet_core::ErrorMessage) -> netlink_packet_core::ErrorMessage {
    e
}

#[cfg(not(target_os = "linux"))]
fn normalize_errno(mut e: netlink_packet_core::ErrorMessage) -> netlink_packet_core::ErrorMessage {
    if let Some(code) = e.code {
        e.code = std::num::NonZeroI32::new(-code.get().abs());
    }
    e
}

/// FreeBSD's `RTM_NEWADDR` (`IFA_FREEBSD = 11`) and `RTM_NEWLINK`
/// (`IFLA_FREEBSD = 64`, `IFLA_FREEBSD_VF = 65`) reuse attribute numbers that
/// `netlink-packet-route` assigns to Linux-specific typed attributes
/// (`IFA_PROTO`, `IFLA_GRO_IPV4_MAX_SIZE`, `IFLA_DPLL_PIN`) with incompatible
/// lengths, causing deserialization failures. Strip those FreeBSD-only vendor
/// nested containers before handing the message to `netlink-packet-route`.
#[cfg(not(target_os = "linux"))]
fn strip_freebsd_nlas(msg: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    use std::borrow::Cow;
    const NLMSG_HDRLEN: usize = 16;
    const RTM_NEWLINK: u16 = 16;
    const RTM_NEWADDR: u16 = 20;
    const NLA_TYPE_MASK: u16 = 0x3fff;

    if msg.len() < NLMSG_HDRLEN {
        return Cow::Borrowed(msg);
    }
    let nlmsg_type = u16::from_ne_bytes([msg[4], msg[5]]);
    let (nla_start, drop_kinds): (usize, &[u16]) = match nlmsg_type {
        RTM_NEWLINK => (NLMSG_HDRLEN + 16, &[64, 65]),
        RTM_NEWADDR => (NLMSG_HDRLEN + 8, &[11]),
        _ => return Cow::Borrowed(msg),
    };
    if msg.len() <= nla_start {
        return Cow::Borrowed(msg);
    }

    let mut pos = nla_start;
    let mut needs_strip = false;
    while pos + 4 <= msg.len() {
        let nla_len = u16::from_ne_bytes([msg[pos], msg[pos + 1]]) as usize;
        let nla_kind = u16::from_ne_bytes([msg[pos + 2], msg[pos + 3]]) & NLA_TYPE_MASK;
        if nla_len < 4 || pos + nla_len > msg.len() {
            return Cow::Borrowed(msg);
        }
        if drop_kinds.contains(&nla_kind) {
            needs_strip = true;
            break;
        }
        pos += (nla_len + 3) & !3;
    }
    if !needs_strip {
        return Cow::Borrowed(msg);
    }

    let mut out = Vec::with_capacity(msg.len());
    out.extend_from_slice(&msg[..nla_start]);
    pos = nla_start;
    while pos + 4 <= msg.len() {
        let nla_len = u16::from_ne_bytes([msg[pos], msg[pos + 1]]) as usize;
        let nla_kind = u16::from_ne_bytes([msg[pos + 2], msg[pos + 3]]) & NLA_TYPE_MASK;
        if nla_len < 4 || pos + nla_len > msg.len() {
            break;
        }
        let aligned = ((nla_len + 3) & !3).min(msg.len() - pos);
        if !drop_kinds.contains(&nla_kind) {
            out.extend_from_slice(&msg[pos..pos + aligned]);
        }
        pos += aligned;
    }
    let new_len = out.len() as u32;
    out[0..4].copy_from_slice(&new_len.to_ne_bytes());
    Cow::Owned(out)
}

fn scan_for_dump_end(mut buffer: &[u8]) -> NetavarkResult<bool> {
    while !buffer.is_empty() {
        let hdr = NetlinkBuffer::new_checked(buffer).map_err(|e| {
            NetavarkError::Message(format!(
                "failed to parse netlink header while draining socket: {e}"
            ))
        })?;

        if hdr.message_type() == NLMSG_DONE || hdr.message_type() == NLMSG_ERROR {
            return Ok(true);
        }

        let len = hdr.length() as usize;
        if buffer.len() == len {
            return Ok(false);
        }
        buffer = &buffer[len..];
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    // builds a minimal netlink message header-only buffer (no payload)
    fn header(len: u32, msg_type: u16) -> Vec<u8> {
        let mut buf = vec![0u8; len as usize];
        buf[0..4].copy_from_slice(&len.to_ne_bytes());
        buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        buf
    }

    const RTM_NEWROUTE: u16 = 24;

    #[test]
    fn finds_done_after_unparseable_message() {
        let mut buffer = Vec::new();
        buffer.extend(header(16, RTM_NEWROUTE)); // normal route
        buffer.extend(header(16, RTM_NEWROUTE)); // stand-in for the broken multicast entry
        buffer.extend(header(16, NLMSG_DONE));

        assert!(scan_for_dump_end(&buffer).unwrap());
    }

    #[test]
    fn needs_more_data_when_buffer_ends_without_done() {
        let mut buffer = Vec::new();
        buffer.extend(header(16, RTM_NEWROUTE));
        buffer.extend(header(16, RTM_NEWROUTE));

        assert!(!scan_for_dump_end(&buffer).unwrap());
    }

    #[test]
    fn treats_error_as_dump_end() {
        let mut buffer = Vec::new();
        buffer.extend(header(16, RTM_NEWROUTE));
        buffer.extend(header(36, NLMSG_ERROR));

        assert!(scan_for_dump_end(&buffer).unwrap());
    }

    #[test]
    fn rejects_corrupt_length() {
        // buffer is only 16 bytes, but its length field lies and claims 100
        let mut buffer = header(16, RTM_NEWROUTE);
        buffer[0..4].copy_from_slice(&100u32.to_ne_bytes());
        assert!(scan_for_dump_end(&buffer).is_err());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn strips_colliding_freebsd_nlas_and_dumps_host_addresses() {
        // Synthetic FreeBSD IPv4 RTM_NEWADDR (type 20) carrying IFA_LOCAL (2) + empty IFA_FREEBSD (11).
        let mut raw = vec![0u8; 36];
        raw[0..4].copy_from_slice(&36u32.to_ne_bytes());
        raw[4..6].copy_from_slice(&20u16.to_ne_bytes()); // RTM_NEWADDR
        raw[16] = libc::AF_INET as u8;
        raw[17] = 24;
        raw[20..24].copy_from_slice(&1u32.to_ne_bytes());
        // IFA_ADDRESS (1), len=8, 10.204.3.1
        raw[24..26].copy_from_slice(&8u16.to_ne_bytes());
        raw[26..28].copy_from_slice(&1u16.to_ne_bytes());
        raw[28..32].copy_from_slice(&[10, 204, 3, 1]);
        // Empty IFA_FREEBSD (0x8000 | 11), len=4 (collides with Linux IFA_PROTO=11)
        raw[32..34].copy_from_slice(&4u16.to_ne_bytes());
        raw[34..36].copy_from_slice(&(0x8000u16 | 11).to_ne_bytes());

        let cleaned = strip_freebsd_nlas(&raw);
        assert_eq!(cleaned.len(), 32);
        let parsed =
            NetlinkMessage::<netlink_packet_route::RouteNetlinkMessage>::deserialize(&cleaned)
                .expect("deserialize stripped RTM_NEWADDR");
        assert!(matches!(
            parsed.payload,
            NetlinkPayload::InnerMessage(netlink_packet_route::RouteNetlinkMessage::NewAddress(_))
        ));

        // Live kernel dump_addresses on this FreeBSD host must succeed without hanging.
        let mut sock =
            Socket::<crate::network::netlink_route::NetlinkRoute>::new().expect("open netlink");
        let addrs = sock.dump_addresses(None).expect("dump_addresses(None)");
        assert!(!addrs.is_empty());
    }
}
