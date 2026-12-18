#!/bin/sh
# End-to-end FreeBSD kernel smoke test for Netavark (VNET jails, epair,
# if_bridge, pf isolation/port-forwarding/firewall-reload, vlanfilter, and
# native BPF dhcp-proxy). Intended for dedicated FreeBSD CI/test VMs as root.
set -eu

NV="${NETAVARK_BIN:-./target/debug/netavark}"
[ -x "$NV" ] || { echo "ERROR: NETAVARK_BIN not executable: $NV" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "ERROR: must run as root" >&2; exit 1; }

WORK="$(mktemp -d /tmp/nv-ci-smoke.XXXXXX)"
CFG="$WORK/config"
RUN="$WORK/run"
mkdir -p "$CFG" "$RUN"
export NETAVARK_PROXY_RUN_DIR_ENV="$RUN"

kldload pf >/dev/null 2>&1 || true
kldload if_bridge >/dev/null 2>&1 || true
kldload if_epair >/dev/null 2>&1 || true

ORIG_PF_ENABLED=0
if pfctl -s info 2>/dev/null | head -n 1 | grep -q "Status: Enabled"; then
    ORIG_PF_ENABLED=1
fi
ORIG_FILTLOC="$(sysctl -n net.pf.filter_local 2>/dev/null || printf 1)"
ORIG_FWD="$(sysctl -n net.inet.ip.forwarding)"

cleanup() {
    rc=$?
    set +e
    for p in "$WORK"/*.pid; do
        if [ -f "$p" ]; then
            pid="$(cat "$p")"
            pkill -P "$pid" 2>/dev/null || true
            kill "$pid" 2>/dev/null || true
        fi
    done
    pkill -f "dhcp-proxy --dir $RUN" 2>/dev/null || true
    for j in nvsmk_s nvsmk_o nvsmk_i nvsmk_v nvsmk_d; do
        jail -r "$j" >/dev/null 2>&1
    done
    for br in nvbr_s nvbr_o nvbr_i nvbr_u nvbr_d; do
        ifconfig "$br" destroy >/dev/null 2>&1
    done
    for a in $(pfctl -a 'netavark/*' -s Anchors 2>/dev/null); do
        for t in $(pfctl -a "$a" -s Tables 2>/dev/null); do
            pfctl -a "$a" -t "$t" -T kill >/dev/null 2>&1
        done
        pfctl -a "$a" -F all >/dev/null 2>&1
    done
    if [ "$(sysctl -n net.pf.filter_local 2>/dev/null || printf '')" != "$ORIG_FILTLOC" ]; then
        pfctl -d >/dev/null 2>&1
        sysctl -q "net.pf.filter_local=$ORIG_FILTLOC" >/dev/null 2>&1
        if [ "$ORIG_PF_ENABLED" -eq 1 ]; then
            pfctl -e >/dev/null 2>&1
        fi
    fi
    if [ -f /etc/pf.conf ]; then
        pfctl -f /etc/pf.conf >/dev/null 2>&1
    else
        pfctl -F all >/dev/null 2>&1
    fi
    if [ "$ORIG_PF_ENABLED" -eq 0 ]; then
        pfctl -d >/dev/null 2>&1
    fi
    sysctl -q "net.inet.ip.forwarding=$ORIG_FWD" >/dev/null 2>&1
    rm -rf "$WORK"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

PASS=0
ok() { PASS=$((PASS + 1)); printf 'PASS [%d] %s\n' "$PASS" "$1"; }
die() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

# Enable filter_local before pf is enabled so host->127.0.0.1 rdr works too.
pfctl -d >/dev/null 2>&1 || true
sysctl net.pf.filter_local=1 >/dev/null
cat >"$WORK/pf.conf" <<'EOF'
nat-anchor "netavark/*"
rdr-anchor "netavark/*"
pass quick on lo0 all
anchor "netavark/*"
block in quick proto tcp to port 29977
pass all keep state
EOF
pfctl -e -f "$WORK/pf.conf" >/dev/null 2>&1 || pfctl -f "$WORK/pf.conf"

nv_run() {
    "$NV" --config "$CFG" --aardvark-binary /usr/bin/true --file "$1" "$2" "$3"
}

write_managed_json() {
    out="$1"; cid="$2"; net="$3"; br="$4"; sub="$5"; gw="$6"; ip="$7"; iso="$8"; int="$9"; pm="${10}"
    cat >"$out" <<EOF
{
  "container_id": "$cid",
  "container_name": "$cid",
  "port_mappings": $pm,
  "networks": {
    "$net": { "static_ips": ["$ip"], "interface_name": "eth0" }
  },
  "network_info": {
    "$net": {
      "name": "$net",
      "id": "id_$net",
      "driver": "bridge",
      "network_interface": "$br",
      "subnets": [{"subnet": "$sub", "gateway": "$gw"}],
      "ipv6_enabled": false,
      "internal": $int,
      "dns_enabled": false,
      "ipam_options": {"driver": "host-local"},
      "options": {"isolate": "$iso"}
    }
  }
}
EOF
}

for j in nvsmk_s nvsmk_o nvsmk_i; do
    jail -c "name=$j" vnet allow.raw_sockets persist
done

write_managed_json "$WORK/s.json" "cid_strict0001" "net_s" "nvbr_s" "10.251.1.0/24" "10.251.1.1" "10.251.1.2" "strict" "false" \
    '[{"host_ip":"","host_port":28180,"container_port":8080,"range":1,"protocol":"tcp"}]'
write_managed_json "$WORK/o.json" "cid_open000002" "net_o" "nvbr_o" "10.251.2.0/24" "10.251.2.1" "10.251.2.2" "false" "false" 'null'
write_managed_json "$WORK/i.json" "cid_intern0003" "net_i" "nvbr_i" "10.251.3.0/24" "10.251.3.1" "10.251.3.2" "strict" "true" 'null'

nv_run "$WORK/s.json" setup nvsmk_s >/dev/null
nv_run "$WORK/o.json" setup nvsmk_o >/dev/null
nv_run "$WORK/i.json" setup nvsmk_i >/dev/null
ok "managed setup (strict, open, internal)"

# Listeners inside strict (8080), internal (8081), and on host blocked port (29977).
jexec nvsmk_s sh -c 'while true; do printf "STRICT_OK\n" | nc -N -l 8080 || break; done' >/dev/null 2>&1 &
echo $! >"$WORK/srv_s.pid"
jexec nvsmk_i sh -c 'while true; do printf "INT_OK\n" | nc -N -l 8081 || break; done' >/dev/null 2>&1 &
echo $! >"$WORK/srv_i.pid"
sh -c 'while true; do printf "HOST_SECRET\n" | nc -N -l 29977 || break; done' >/dev/null 2>&1 &
echo $! >"$WORK/srv_h.pid"
sleep 1

# 1. Published port works from host loopback AND from peer open container.
[ "$(nc -w 2 127.0.0.1 28180 | tr -d '\r\n')" = "STRICT_OK" ] || die "host->127.0.0.1:28180 published port failed"
[ "$(jexec nvsmk_o nc -w 2 10.251.2.1 28180 | tr -d '\r\n')" = "STRICT_OK" ] || die "peer->host_ip:28180 published port failed"
ok "published port forwarding works across host and isolated peers"

# 2. Bidirectional isolation: strict->open, open->strict (floating-state test), open->internal, internal->open all blocked.
! jexec nvsmk_s ping -c 1 -t 1 10.251.2.2 >/dev/null 2>&1 || die "strict->open should be blocked"
! jexec nvsmk_o ping -c 1 -t 1 10.251.1.2 >/dev/null 2>&1 || die "open->strict should be blocked"
! jexec nvsmk_o nc -z -w 1 10.251.1.2 8080 >/dev/null 2>&1 || die "open->strict direct TCP bypassed floating state"
! jexec nvsmk_o nc -z -w 1 10.251.3.2 8081 >/dev/null 2>&1 || die "open->internal direct TCP should be blocked"
! jexec nvsmk_i ping -c 1 -t 1 10.251.2.1 >/dev/null 2>&1 || die "internal->off-subnet should be blocked"
jexec nvsmk_i ping -c 1 -t 2 10.251.3.1 >/dev/null 2>&1 || die "internal->own gateway should succeed"
ok "bidirectional pf isolation (strict and internal) enforced"

# 3. Host pf.conf block rule (:29977) and peer bridge gateway IPs are NOT bypassed by (self).
! jexec nvsmk_s nc -z -w 1 10.251.1.1 29977 >/dev/null 2>&1 || die "strict container bypassed host pf.conf block rule"
! jexec nvsmk_s ping -c 1 -t 1 10.251.3.1 >/dev/null 2>&1 || die "strict container reached internal peer gateway"
ok "host pf.conf block policy and peer gateways protected"

# 4. firewall-reload restores flushed sub-anchors.
for a in $(pfctl -a 'netavark/*' -s Anchors 2>/dev/null); do
    pfctl -a "$a" -F all >/dev/null 2>&1 || true
done
"$NV" --config "$CFG" firewall-reload
[ "$(nc -w 2 127.0.0.1 28180 | tr -d '\r\n')" = "STRICT_OK" ] || die "published port failed after firewall-reload"
ok "firewall-reload restored pf anchors"

# 5. Dead-jail teardown cleans orphaned epair, anchor, and bridge cleanly.
jail -r nvsmk_i
nv_run "$WORK/i.json" teardown nvsmk_i >/dev/null
! ifconfig nvbr_i >/dev/null 2>&1 || die "nvbr_i leaked after dead-jail teardown"
nv_run "$WORK/s.json" teardown nvsmk_s >/dev/null
nv_run "$WORK/o.json" teardown nvsmk_o >/dev/null
jail -r nvsmk_s
jail -r nvsmk_o
ok "dead-jail and normal managed teardown clean"

# 6. Unmanaged bridge vlanfilter validation (both missing vlanfilter and missing -o vlan=).
ifconfig bridge create name nvbr_u up >/dev/null
jail -c name=nvsmk_v vnet persist
write_unmg_json() {
    out="$1"; vlan_opt="$2"
    cat >"$out" <<EOF
{
  "container_id": "cid_vlan000004",
  "container_name": "cid_vlan000004",
  "port_mappings": null,
  "networks": { "net_u": { "static_ips": ["10.251.4.2"], "interface_name": "eth0" } },
  "network_info": {
    "net_u": {
      "name": "net_u", "id": "id_net_u", "driver": "bridge", "network_interface": "nvbr_u",
      "subnets": [{"subnet": "10.251.4.0/24"}], "ipv6_enabled": false, "internal": false,
      "dns_enabled": false, "ipam_options": {"driver": "host-local"},
      "options": {"mode": "unmanaged"$vlan_opt}
    }
  }
}
EOF
}
write_unmg_json "$WORK/u_vlan.json" ', "vlan": "100"'
write_unmg_json "$WORK/u_novlan.json" ''
! nv_run "$WORK/u_vlan.json" setup nvsmk_v >/dev/null 2>&1 || die "vlan=100 without vlanfilter should fail"
ifconfig nvbr_u vlanfilter
! nv_run "$WORK/u_novlan.json" setup nvsmk_v >/dev/null 2>&1 || die "missing -o vlan= on vlanfilter bridge should fail"
nv_run "$WORK/u_vlan.json" setup nvsmk_v >/dev/null
ifconfig nvbr_u | grep -q "untagged 100" || die "bridge member missing untagged 100 PVID"
nv_run "$WORK/u_vlan.json" teardown nvsmk_v >/dev/null
jail -r nvsmk_v
ifconfig nvbr_u destroy
ok "unmanaged bridge vlanfilter checks and PVID assignment"

# 7. Native BPF dhcp-proxy end-to-end DORA + ping + teardown release (pure base cc /dev/bpf server).
command -v cc >/dev/null 2>&1 || die "base C compiler (cc) required for BPF DHCP smoke check"
ifconfig bridge create name nvbr_d up >/dev/null
ifconfig nvbr_d inet 10.251.5.1/24 >/dev/null
cat >"$WORK/dhcpd.c" <<'CEOF'
#include <sys/types.h>
#include <sys/ioctl.h>
#include <net/bpf.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static uint32_t csum_add(uint32_t a, const uint8_t *b, size_t n) {
    while (n > 1) { a += ((uint32_t)b[0] << 8) | b[1]; b += 2; n -= 2; }
    if (n) a += (uint32_t)b[0] << 8;
    while (a >> 16) a = (a & 0xffff) + (a >> 16);
    return a;
}
int main(int argc, char **argv) {
    if (argc < 4) return 1;
    uint8_t smac[6] = {0};
    struct ifaddrs *ifap, *ifa;
    if (getifaddrs(&ifap) != 0) return 1;
    for (ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (strcmp(ifa->ifa_name, argv[1]) == 0 && ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_LINK) {
            struct sockaddr_dl *sdl = (struct sockaddr_dl *)ifa->ifa_addr;
            if (sdl->sdl_alen == 6) memcpy(smac, LLADDR(sdl), 6);
        }
    }
    freeifaddrs(ifap);
    struct in_addr srv, yi;
    inet_aton(argv[2], &srv);
    inet_aton("10.251.5.42", &yi);
    int bpf = open("/dev/bpf", O_RDWR);
    if (bpf < 0) return 1;
    struct ifreq ifr; memset(&ifr, 0, sizeof(ifr));
    strlcpy(ifr.ifr_name, argv[1], sizeof(ifr.ifr_name));
    u_int one = 1, blen = 4096;
    if (ioctl(bpf, BIOCSETIF, &ifr) < 0) return 1;
    ioctl(bpf, BIOCIMMEDIATE, &one);
    ioctl(bpf, BIOCSHDRCMPLT, &one);
    ioctl(bpf, BIOCGBLEN, &blen);
    uint8_t *rbuf = malloc(blen);
    for (;;) {
        ssize_t n = read(bpf, rbuf, blen);
        if (n <= 0) continue;
        size_t off = 0;
        while (off + sizeof(struct bpf_hdr) <= (size_t)n) {
            struct bpf_hdr h; memcpy(&h, rbuf + off, sizeof(h));
            const uint8_t *p = rbuf + off + h.bh_hdrlen;
            size_t plen = h.bh_caplen;
            off += BPF_WORDALIGN(h.bh_hdrlen + h.bh_caplen);
            if (plen < 14 + 20 + 8 + 244 || p[12] != 0x08 || p[13] != 0x00 || p[23] != 17) continue;
            size_t ihl = (p[14] & 0x0f) * 4;
            if (plen < 14 + ihl + 8 + 244) continue;
            const uint8_t *udp = p + 14 + ihl;
            if (((udp[2] << 8) | udp[3]) != 67) continue;
            const uint8_t *d = udp + 8;
            size_t dlen = plen - (14 + ihl + 8);
            if (d[0] != 1 || memcmp(d + 236, "\x63\x82\x53\x63", 4) != 0) continue;
            uint8_t mtype = 0;
            for (size_t i = 240; i < dlen && d[i] != 255;) {
                if (d[i] == 0) { i++; continue; }
                if (i + 1 >= dlen || i + 2 + d[i + 1] > dlen) break;
                if (d[i] == 53 && d[i + 1] == 1) mtype = d[i + 2];
                i += 2 + d[i + 1];
            }
            if (mtype == 7) {
                FILE *f = fopen(argv[3], "w");
                if (f) { fprintf(f, "released\n"); fclose(f); }
                return 0;
            }
            if (mtype != 1 && mtype != 3) continue;
            uint8_t out[600]; memset(out, 0, sizeof(out));
            memcpy(out, d + 28, 6); memcpy(out + 6, smac, 6);
            out[12] = 0x08; out[13] = 0x00;
            uint8_t *r = out + 14 + 20 + 8;
            r[0] = 2; r[1] = 1; r[2] = 6;
            memcpy(r + 4, d + 4, 4);
            memcpy(r + 16, &yi.s_addr, 4);
            memcpy(r + 20, &srv.s_addr, 4);
            memcpy(r + 28, d + 28, 6);
            memcpy(r + 236, "\x63\x82\x53\x63", 4);
            size_t o = 240;
            r[o++] = 53; r[o++] = 1; r[o++] = (mtype == 1) ? 2 : 5;
            r[o++] = 54; r[o++] = 4; memcpy(r + o, &srv.s_addr, 4); o += 4;
            r[o++] = 1;  r[o++] = 4; r[o++] = 255; r[o++] = 255; r[o++] = 255; r[o++] = 0;
            r[o++] = 3;  r[o++] = 4; memcpy(r + o, &srv.s_addr, 4); o += 4;
            r[o++] = 6;  r[o++] = 4; memcpy(r + o, &srv.s_addr, 4); o += 4;
            uint32_t nl = htonl(60);
            r[o++] = 51; r[o++] = 4; memcpy(r + o, &nl, 4); o += 4;
            r[o++] = 255;
            if (o < 300) o = 300;
            uint16_t ulen = htons((uint16_t)(8 + o)), iplen = htons((uint16_t)(28 + o));
            uint8_t *ip = out + 14;
            ip[0] = 0x45; memcpy(ip + 2, &iplen, 2); ip[6] = 0x40; ip[8] = 64; ip[9] = 17;
            memcpy(ip + 12, &srv.s_addr, 4); memcpy(ip + 16, &yi.s_addr, 4);
            uint16_t ic = htons((uint16_t)~csum_add(0, ip, 20)); memcpy(ip + 10, &ic, 2);
            uint8_t *u = out + 34;
            uint16_t sp = htons(67), dp = htons(68);
            memcpy(u, &sp, 2); memcpy(u + 2, &dp, 2); memcpy(u + 4, &ulen, 2);
            uint8_t ps[12] = {0};
            memcpy(ps, &srv.s_addr, 4); memcpy(ps + 4, &yi.s_addr, 4); ps[9] = 17; memcpy(ps + 10, &ulen, 2);
            uint16_t uc = htons((uint16_t)~csum_add(csum_add(0, ps, 12), u, 8 + o));
            if (uc == 0) uc = 0xffff;
            memcpy(u + 6, &uc, 2);
            write(bpf, out, 42 + o);
        }
    }
}
CEOF
cc -O2 -o "$WORK/dhcpd" "$WORK/dhcpd.c"
"$WORK/dhcpd" nvbr_d 10.251.5.1 "$WORK/dhcp.rel" &
echo $! >"$WORK/dhcpd.pid"
sleep 0.5
kill -0 "$(cat "$WORK/dhcpd.pid")" 2>/dev/null || die "mock BPF DHCP server failed to start"
jail -c name=nvsmk_d vnet allow.raw_sockets persist
cat >"$WORK/d.json" <<'EOF'
{
  "container_id": "cid_dhcp000005",
  "container_name": "cid_dhcp000005",
  "port_mappings": null,
  "networks": { "net_d": { "interface_name": "eth0" } },
  "network_info": {
    "net_d": {
      "name": "net_d", "id": "id_net_d", "driver": "bridge", "network_interface": "nvbr_d",
      "ipv6_enabled": false, "internal": false, "dns_enabled": false,
      "ipam_options": {"driver": "dhcp"},
      "options": {"mode": "unmanaged"}
    }
  }
}
EOF
nv_run "$WORK/d.json" setup nvsmk_d >/dev/null
jexec nvsmk_d ifconfig eth0 | grep -q "10.251.5.42" || die "DHCP lease IP 10.251.5.42 missing in jail"
jexec nvsmk_d ping -c 1 -t 2 10.251.5.1 >/dev/null || die "DHCP container could not ping bridge gateway"
nv_run "$WORK/d.json" teardown nvsmk_d >/dev/null
sleep 0.5
[ -f "$WORK/dhcp.rel" ] || die "DHCPRELEASE was not received on teardown"
jail -r nvsmk_d
ifconfig nvbr_d destroy
ok "native BPF dhcp-proxy auto-spawn, DORA, gateway ping, and DHCPRELEASE teardown"

printf 'ALL %d FREEBSD SMOKE CHECKS PASSED\n' "$PASS"
