from __future__ import annotations

import ipaddress

from .colours import C, clr
from .ipv6util import mac_to_eui64_link_local, solicited_node_dst_mac, solicited_node_multicast
from .ui import err, print_header, section

def _valid_mac(mac: str) -> bool:
    parts = mac.split(":")
    if len(parts) != 6:
        return False
    try:
        return all(0 <= int(p, 16) <= 0xff and len(p) in (1, 2) for p in parts)
    except ValueError:
        return False

def module_ipv6_calc():
    print_header("IPv6 / NDP Calculator — Offline Address Toolkit")
    print()
    print(clr("  [1]  MAC → EUI-64 link-local (+ solicited-node info)", C.WHITE))
    print(clr("  [2]  IPv6 → solicited-node multicast + L2 multicast MAC", C.WHITE))
    print(clr("  [3]  Expand / compress an IPv6 address", C.WHITE))
    print()
    sel = input(clr("  [»] Select [1-3]: ", C.CYAN)).strip()

    if sel == "1":
        mac = input(clr("  [»] MAC address (aa:bb:cc:dd:ee:ff): ", C.CYAN)).strip().lower()
        if not _valid_mac(mac):
            err("Invalid MAC address.")
            return
        mac = ":".join(f"{int(p,16):02x}" for p in mac.split(":"))
        try:
            ll  = mac_to_eui64_link_local(mac)
            snm = solicited_node_multicast(ll)
            dmac = solicited_node_dst_mac(ll)
        except Exception as e:
            err(f"Computation failed: {e}")
            return
        section("Results")
        print(f"  {clr('Input MAC', C.CYAN):<28} {clr(mac, C.WHITE)}")
        print(f"  {clr('EUI-64 link-local', C.CYAN):<28} {clr(ll, C.YELLOW)}")
        print(f"  {clr('Solicited-node mcast', C.CYAN):<28} {clr(snm, C.TEAL)}")
        print(f"  {clr('L2 multicast MAC', C.CYAN):<28} {clr(dmac, C.LIME)}")

    elif sel == "2":
        raw = input(clr("  [»] IPv6 address: ", C.CYAN)).strip()
        try:
            addr = ipaddress.IPv6Address(raw)
        except ValueError:
            err("Invalid IPv6 address.")
            return
        snm  = solicited_node_multicast(str(addr))
        dmac = solicited_node_dst_mac(str(addr))
        section("Results")
        print(f"  {clr('Input', C.CYAN):<28} {clr(str(addr), C.WHITE)}")
        print(f"  {clr('Exploded', C.CYAN):<28} {clr(addr.exploded, C.DIM + C.WHITE)}")
        print(f"  {clr('Solicited-node mcast', C.CYAN):<28} {clr(snm, C.TEAL)}")
        print(f"  {clr('L2 multicast MAC', C.CYAN):<28} {clr(dmac, C.LIME)}")

    elif sel == "3":
        raw = input(clr("  [»] IPv6 address: ", C.CYAN)).strip()
        try:
            addr = ipaddress.IPv6Address(raw)
        except ValueError:
            err("Invalid IPv6 address.")
            return
        section("Results")
        print(f"  {clr('Compressed', C.CYAN):<28} {clr(addr.compressed, C.YELLOW)}")
        print(f"  {clr('Exploded', C.CYAN):<28} {clr(addr.exploded, C.WHITE)}")
        print(f"  {clr('Is link-local', C.CYAN):<28} {clr(str(addr.is_link_local), C.TEAL)}")
        print(f"  {clr('Is multicast', C.CYAN):<28} {clr(str(addr.is_multicast), C.TEAL)}")
        print(f"  {clr('Is private', C.CYAN):<28} {clr(str(addr.is_private), C.TEAL)}")
    else:
        err("Unknown selection.")
