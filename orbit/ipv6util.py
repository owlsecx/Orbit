from __future__ import annotations

from ipaddress import IPv6Address

from .deps import ICMPv6NDOptDNSSL, ICMPv6NDOptMTU, ICMPv6NDOptPrefixInfo, ICMPv6NDOptRDNSS, ICMPv6NDOptSrcLLAddr, ICMPv6ND_RA

def mac_to_eui64_link_local(mac: str) -> str:
    parts = mac.lower().split(":")
    parts.insert(3, "ff")
    parts.insert(4, "fe")
    parts[0] = f"{int(parts[0], 16) ^ 0x02:02x}"
    groups   = [parts[i] + parts[i+1] for i in range(0, 8, 2)]
    return "fe80::" + ":".join(groups)

def solicited_node_multicast(ipv6: str) -> str:
    addr  = IPv6Address(ipv6)
    last3 = addr.packed[-3:]
    return f"ff02::1:ff{last3[0]:02x}:{last3[1]:02x}{last3[2]:02x}"

def solicited_node_dst_mac(ipv6: str) -> str:
    addr  = IPv6Address(ipv6)
    last4 = addr.packed[-4:]
    return f"33:33:{last4[0]:02x}:{last4[1]:02x}:{last4[2]:02x}:{last4[3]:02x}"

def parse_ra_options(pkt):
    prefixes      = []
    mtus          = []
    rdnss_entries = []
    dnssl_entries = []
    src_mac       = None

    layer = pkt[ICMPv6ND_RA].payload
    while layer and layer.name != "NoPayload":
        if isinstance(layer, ICMPv6NDOptPrefixInfo):
            flags = "".join(f for f, attr in [("L","L"),("A","A"),("R","R")]
                            if getattr(layer, attr, 0))
            flags = flags or "—"
            prefixes.append({
                "prefix"   : f"{layer.prefix}/{layer.prefixlen}",
                "valid"    : layer.validlifetime,
                "preferred": layer.preferredlifetime,
                "flags"    : flags,
            })
        elif isinstance(layer, ICMPv6NDOptMTU):
            mtus.append(layer.mtu)
        elif isinstance(layer, ICMPv6NDOptRDNSS):
            rdnss_entries.append(([str(ip) for ip in layer.dns], layer.lifetime))
        elif isinstance(layer, ICMPv6NDOptDNSSL):
            dnssl_entries.append((layer.searchlist, layer.lifetime))
        elif isinstance(layer, ICMPv6NDOptSrcLLAddr):
            src_mac = layer.lladdr
        layer = layer.payload

    return prefixes, mtus, rdnss_entries, dnssl_entries, src_mac
