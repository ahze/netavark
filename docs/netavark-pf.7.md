% NETAVARK-PF 7 Netavark pf Interactions Man Page
% Michael Johnson
% November 2026

## Name

netavark-pf - description of the interaction of Netavark and pf on FreeBSD

## Description

On FreeBSD, Netavark uses the `pf` firewall driver by default.
It can also be selected by setting `firewall_driver` to `pf` in `containers.conf`, or with the `NETAVARK_FW` environment variable.
The driver talks to `/dev/pf` through `libpfctl` and keeps every rule it adds in anchors under `netavark/`.
It never edits the host's `pf.conf` or loads the main ruleset.

### Host Configuration

pf must be enabled, and the host's `pf.conf` must include the Netavark anchors:

```
nat-anchor "netavark/*"
rdr-anchor "netavark/*"
anchor "netavark/*"
```

`nat-anchor` and `rdr-anchor` go with the translation rules, and `anchor` goes with the filter rules.
Without these lines pf still accepts the anchor rules, but never evaluates them: containers have no outbound NAT, no isolation, and published ports do not answer.
The older root-ruleset `table <netavark-subnets> persist` and `table <netavark-isolated> persist` declarations are no longer needed; keeping them in an existing `pf.conf` is harmless, though Netavark leaves them empty.

Netavark adds no general `pass` rules for ordinary container traffic.
A ruleset that blocks by default must pass traffic to and from the container subnets itself after `anchor "netavark/*"` (for example `pass from 10.88.0.0/16` and `pass to 10.88.0.0/16`, which also covers bridge member `epair` interfaces when `net.link.bridge.pfil_member=1`).
For published ports, `rdr pass` admits redirected connections on entry with `tag netavark-rdr` and a `pass out quick` rule on the destination bridge creates outbound state so redirected traffic reaches the container and replies pass `<isolated>`.

To reach published ports through the host's own addresses, including `127.0.0.1`, set `net.pf.filter_local` before pf is enabled:

```
# sysctl net.pf.filter_local=1
# echo net.pf.filter_local=1 >> /etc/sysctl.conf
# sysrc -f /boot/loader.conf pf_load=YES
```

The setting only takes effect when pf is enabled after it.
At boot, `/etc/sysctl.conf` is applied before the pf module is loaded unless the loader loads it, which is what `pf_load=YES` does.
If pf is already running, disable and enable it again after changing the setting (`pfctl -d; pfctl -e`).
Without it, connections from the host to a published port on a local address time out, while connections from other hosts work.
Do not use `set skip on lo` or `set skip on lo0` in `pf.conf`: `set skip` bypasses `pf` translation (`rdr-anchor`) on `lo0` before redirects are evaluated, breaking host connections to `127.0.0.1` and local host IPs even when `net.pf.filter_local=1` is set (use `pass on lo0` instead if your ruleset blocks by default).

Netavark enables IP forwarding (`net.inet.ip.forwarding`, and `net.inet6.ip6.forwarding` for IPv6 networks) when it sets up a network.
On hosts that configure their own external IPv6 address via SLAAC Router Advertisements, also set `net.inet6.ip6.rfc6204w3=1` in `/etc/sysctl.conf` so enabling `net.inet6.ip6.forwarding` does not cause the host to ignore RAs.

`aardvark-dns` binds port 53 on each network's gateway address.
If a resolver on the host is bound to `*:53` (for example `dnsmasq` or `unbound`), `aardvark-dns` fails to bind (`Address already in use`) and podman reports `"aardvark-dns failed to start"`.
Setting `dns_bind_port` under `[network]` in `containers.conf` moves `aardvark-dns` to that port and the `pf` driver redirects each network gateway's port 53 to it.
Set `dns_bind_port` before starting containers; if it is changed while containers are running, stop `aardvark-dns` and restart the containers that use DNS.

`aardvark-dns` 2.1.0 requires inotify (`vfs.inotify.max_user_instances` must be `0` or higher, default `256`).

### Rules

Each network gets an anchor named after the network (`netavark/<hash>`).
It holds per-family outbound NAT on the interface of that family's default route (skipped cleanly if the host has no default route for that family), and the isolation rules when the network is internal or has the `isolate` option.
Each container with published ports gets an anchor named after the network and the container ID (`netavark/<hash>-<id>`).
It holds `rdr pass ... tag netavark-rdr` rules that redirect the host ports to the container (`0.0.0.0` scoped to IPv4, `::` scoped to IPv6, and loopback host IPs scoped to `lo0`), a NAT rule on the bridge so that the container itself and the host's loopback can reach the published ports (widened to all sources when the container has additional networks or `no_default_route`, so replies return through the bridge), and a `pass out quick` rule on the bridge matching `tagged netavark-rdr` so outbound bridge state permits replies from isolated networks.
When `dns_bind_port` is set to a port other than 53, per-container port-53 redirects (`from <container_ip>`) are placed in an early `netavark/00-<hash>-<id>` anchor so they always evaluate before any container's published port-53 rule without intercepting host or LAN DNS queries.

Each isolated network anchor carries its own `table <isolated>` listing the subnets of the peer Netavark networks it may not reach (`isolate=strict` lists every other Netavark subnet; `isolate=true` lists the subnets of other isolated networks).
Netavark updates the `<isolated>` tables across active network anchors whenever a network is set up or torn down.
Isolation matches the nftables driver: an isolated network blocks traffic both entering and leaving its bridge to or from `<isolated>` peer subnets (with `isolate=strict`, every other Netavark subnet; otherwise, the isolated ones), while published ports remain reachable across networks because `rdr pass` sets `tag netavark-rdr` and a `pass out quick ... tagged netavark-rdr` rule creates outbound state on the destination bridge.
Internal networks carry an `<onlink>` table of their own subnets (plus IPv6 link-local Neighbor Discovery prefixes when IPv6 is enabled) and block traffic entering or leaving the bridge outside `<onlink>`.

The anchors can be listed with:

```
# pfctl -s Anchors -a netavark
```

When a container or network is removed, matching `pf` states for the container's addresses are killed and its rules, NAT rules, and `<isolated>` table are flushed; `pf`'s background purge thread then removes the empty sub-anchor on its next purge interval (10 seconds by default).

### Reloading pf

Reloading the ruleset (`service pf reload`, `pfctl -f /etc/pf.conf`), restarting pf (`service pf restart`), and flushing the main ruleset followed by reloading `pf.conf` (`pfctl -F all && pfctl -f /etc/pf.conf`) all keep the rules, NAT rules, and `<isolated>` tables inside the `netavark/*` sub-anchors in place, so outbound NAT, published ports, and network isolation keep working without running Netavark again.
A bare `pfctl -F all` without reloading `pf.conf` removes the `netavark/*` anchor hooks from the main ruleset until `pf.conf` is loaded again.
If the `netavark/*` sub-anchors themselves are flushed directly, restore the rules and tables of running containers from Netavark's firewall state with:

```
# netavark firewall-reload
```

### Unmanaged Bridges, DHCP, and VLANs

A bridge network created with `-o mode=unmanaged --interface-name <host_bridge>` attaches containers directly to an existing host bridge (FreeBSD's counterpart to Linux `macvlan`).
Netavark adds each container's `epair` interface to that bridge without creating the bridge, assigning a gateway, adding outbound NAT, or adding the subnet to `<isolated>` tables.
Default `host-local` IPAM (`--subnet`, `--ip`, `--ip-range`, `--mac-address`) gives containers static or pooled LAN addresses on that bridge; with `--ipam-driver none`, address assignment is left to inside the container.
Passing `--ipam-driver dhcp` on an unmanaged bridge acquires and renews an IPv4 lease from the LAN's DHCP server via `netavark dhcp-proxy` over `/dev/bpf` (automatically started on demand at `/var/run/podman/nv-proxy.sock` with logs in `/var/run/podman/nv-proxy.log`, sending a MAC-based Option 61 Client-ID, renewing at T1/T2, releasing on container stop unless the VNET jail was already destroyed, and disabling `aardvark-dns` by default unless network `--dns` is set).
When a container is attached to both a `--ipam-driver dhcp` bridge and a non-internal `aardvark-dns` network without container `--dns`, `/etc/resolv.conf` points to `aardvark-dns` and forwards external queries to the DHCP lease's DNS servers.
Passing `-o vlan=<vid>` (`1`–`4094`) on an unmanaged bridge configures the container's bridge member port with untagged PVID `<vid>` (`ifconfig <host_bridge> untagged <epair> <vid>`); the host bridge must already have `vlanfilter` enabled (`ifconfig <host_bridge> vlanfilter`).
If the host bridge has no IP address of its own and `host-local` IPAM is used, pass `--disable-dns` when creating the network (otherwise `aardvark-dns` has no address on the bridge to bind to).
When DNS is enabled on an unmanaged bridge and `dns_bind_port` is set to a port other than 53, Netavark installs a `netavark/00-<hash>-<id>` redirect scoped to each container's address so host or LAN resolvers listening on port 53 are unaffected.

### Plugin Drivers

Third-party Netavark plugin drivers work on FreeBSD.
The `<netns>` argument passed to `setup` and `teardown` is the container's VNET jail name (its container ID) rather than a Linux `/run/netns` path, and the status block returned by the plugin is reported by `podman inspect`.

### Limitations

Connecting from the host itself to a published port via the IPv6 loopback address (`[::1]:port`) is dropped by FreeBSD's RFC 4291 loopback scope check on return packets (`ip6s_badscope`); connect via `127.0.0.1`, the bridge gateway IPv6 address, or a non-loopback host IPv6 address instead.
FreeBSD `pf` does not rewrite SCTP destination ports on `rdr`, so SCTP port mappings require matching host and container port numbers.

## SEE ALSO

netavark(1), pf.conf(5), pfctl(8), containers.conf(5)

## Authors

Michael Johnson
