from __future__ import annotations

import time
from collections import defaultdict
from ipaddress import ip_network

from .colours import C, clr
from .deps import Ether, HAS_TQDM, ICMPv6NDOptSrcLLAddr, ICMPv6ND_NA, ICMPv6ND_NS, ICMPv6ND_RA, IPv6, get_if_hwaddr, sniff, srp, tqdm
from .export import prompt_export
from .ipv6util import mac_to_eui64_link_local, parse_ra_options, solicited_node_dst_mac, solicited_node_multicast
from .netutil import pick_interface
from .oui import vendor_lookup
from .ui import err, info, ok, print_header, section, ts, warn

def ndp_scan_single(target_ipv6: str, iface: str, timeout=2) -> dict | None:
    my_mac        = get_if_hwaddr(iface)
    my_link_local = mac_to_eui64_link_local(my_mac)
    sol_node      = solicited_node_multicast(target_ipv6)
    dst_mac       = solicited_node_dst_mac(target_ipv6)

    ns = (
        Ether(dst=dst_mac) /
        IPv6(src=my_link_local, dst=sol_node, hlim=255) /
        ICMPv6ND_NS(tgt=target_ipv6) /
        ICMPv6NDOptSrcLLAddr(lladdr=my_mac)
    )
    try:
        ans, _ = srp(ns, iface=iface, timeout=timeout, verbose=0)
        for _, rcv in ans:
            if ICMPv6ND_NA in rcv:
                src_ip  = rcv[IPv6].src
                src_mac = rcv[ICMPv6NDOptSrcLLAddr].lladdr if rcv.haslayer(ICMPv6NDOptSrcLLAddr) else "??"
                return {"ipv6": src_ip, "mac": src_mac, "vendor": vendor_lookup(src_mac)}
    except Exception:
        pass
    return None

def module_ndp_active():
    print_header("NDP Active Scan — IPv6 Host Discovery")

    target = input(clr("\n  [»] IPv6 prefix (e.g. 2001:db8::/120): ", C.CYAN)).strip()
    if not target:
        err("No prefix specified.")
        return

    try:
        net   = ip_network(target, strict=False)
        hosts = list(net.hosts())[:200]
    except ValueError as e:
        err(f"Invalid IPv6 prefix: {e}")
        return

    raw_t = input(clr(f"  [»] Probe timeout in seconds [1.2]: ", C.CYAN)).strip()
    try:
        probe_timeout = float(raw_t) if raw_t else 1.2
    except ValueError:
        probe_timeout = 1.2

    iface = pick_interface()
    section(f"Scanning {len(hosts)} IPv6 addresses on {iface}")

    results = []
    if HAS_TQDM:
        iterator = tqdm(hosts, ncols=68, bar_format="  {l_bar}{bar}| {n_fmt}/{total_fmt}")
    else:
        iterator = hosts
        info(f"Scanning {len(hosts)} addresses (install tqdm for progress bar)…")

    for ip in iterator:
        res = ndp_scan_single(str(ip), iface, timeout=probe_timeout)
        if res:
            results.append(res)
        time.sleep(0.03)

    if results:
        section(f"Live IPv6 Hosts — {len(results)} found")
        print(f"  {clr('IPv6', C.CYAN):<44} {clr('MAC', C.CYAN):<22} {clr('Vendor', C.CYAN)}")
        print(clr("  " + "─" * 90, C.DIM))
        for r in sorted(results, key=lambda x: x["ipv6"]):
            print(f"  {clr(r['ipv6'], C.WHITE):<44} {clr(r['mac'], C.YELLOW):<22} {clr(r['vendor'], C.TEAL)}")
    else:
        warn("No live hosts found.")

    prompt_export("NDP Active Scan", results, ["ipv6","mac","vendor"])

# ═══════════════════════════════════════════════════════════════════════
#  MODULE 3: NDP PASSIVE SNIFF
# ═══════════════════════════════════════════════════════════════════════
def module_ndp_passive():
    print_header("NDP Passive Sniff — NS / NA / RA Capture")

    raw = input(clr("\n  [»] Sniff duration in seconds [60]: ", C.CYAN)).strip()
    dur = int(raw) if raw.isdigit() else 60

    iface = pick_interface()

    section(f"Passive NDP/RA listening on {clr(iface, C.WHITE)} for {clr(str(dur)+'s', C.WHITE)}")
    print(clr(f"  │  Started at {ts()}", C.DIM))
    print(clr("  │  Waiting for NS / NA / RA messages …  (Ctrl+C to stop early)", C.DIM))
    print()

    discovered     = defaultdict(set)
    prefixes_info  = defaultdict(list)
    mtu_info       = defaultdict(list)
    rdnss_info     = defaultdict(list)
    dnssl_info     = defaultdict(list)
    reachable_info = {}
    retrans_info   = {}
    event_log      = []

    def handle_pkt(pkt):
        if not pkt.haslayer(IPv6):
            return

        ipv6_src = pkt[IPv6].src
        mac_src  = pkt[Ether].src if pkt.haslayer(Ether) else "??"
        msg_type = None

        if ICMPv6ND_NS in pkt:
            tgt = pkt[ICMPv6ND_NS].tgt
            msg_type = f"NS → {tgt}"
            if pkt.haslayer(ICMPv6NDOptSrcLLAddr):
                mac_src = pkt[ICMPv6NDOptSrcLLAddr].lladdr
            discovered[tgt].add(mac_src)
            discovered[ipv6_src].add(mac_src)

        elif ICMPv6ND_NA in pkt:
            tgt = pkt[ICMPv6ND_NA].tgt
            msg_type = f"NA for {tgt}"
            if pkt.haslayer(ICMPv6NDOptSrcLLAddr):
                mac_src = pkt[ICMPv6NDOptSrcLLAddr].lladdr
            discovered[tgt].add(mac_src)
            discovered[ipv6_src].add(mac_src)

        elif ICMPv6ND_RA in pkt:
            msg_type = "RA"
            discovered[ipv6_src].add(mac_src)
            ra = pkt[ICMPv6ND_RA]
            if ra.reachabletime > 0:
                reachable_info[ipv6_src] = ra.reachabletime
            if ra.retranstimer > 0:
                retrans_info[ipv6_src] = ra.retranstimer

            prefixes, mtus, rdnss, dnssl, opt_mac = parse_ra_options(pkt)
            if opt_mac:
                mac_src = opt_mac
                discovered[ipv6_src].add(mac_src)
            if prefixes:  prefixes_info[ipv6_src].extend(prefixes)
            if mtus:      mtu_info[ipv6_src].extend(mtus)
            if rdnss:
                rdnss_info[ipv6_src].extend(rdnss)
                for servers, lt in rdnss:
                    msg_type += f" | RDNSS({lt}s): {', '.join(servers)}"
            if dnssl:
                dnssl_info[ipv6_src].extend(dnssl)
                for domains, lt in dnssl:
                    msg_type += f" | DNSSL({lt}s): {', '.join(domains)}"

        if msg_type:
            now = time.strftime("%H:%M:%S")
            print(f"  {clr(f'[{now}]', C.DIM)} {clr(msg_type, C.WHITE)}")
            print(f"  {clr('│', C.DIM)}  {clr(ipv6_src, C.CYAN):<32}  MAC: {clr(mac_src, C.YELLOW)}")
            event_log.append({"time": now, "type": msg_type, "src": ipv6_src, "mac": mac_src})

    bpf = "icmp6 and (ip6[40] = 134 or ip6[40] = 135 or ip6[40] = 136)"
    try:
        sniff(iface=iface, filter=bpf, prn=handle_pkt,
              timeout=dur, store=False, quiet=True)
    except KeyboardInterrupt:
        warn("Sniff interrupted by user.")
    except Exception as e:
        err(f"Sniff error: {e}")

    # ── Summary tables ───────────────────────────────────────
    has_data = any([discovered, prefixes_info, mtu_info,
                    rdnss_info, dnssl_info, reachable_info, retrans_info])

    if not has_data:
        warn("No NDP/RA messages captured.")
        return

    print()
    print(clr("─" * 68, C.CYAN))
    ok("Passive NDP & RA Summary")

    all_export_rows = []
    all_columns     = ["table","field","value","extra"]

    if discovered:
        section("Live IPv6 → MACs")
        print(f"  {clr('IPv6', C.CYAN):<44} {clr('MACs', C.CYAN):<24} {clr('Vendor', C.CYAN)}")
        print(clr("  " + "─" * 85, C.DIM))
        for ip, macs in sorted(discovered.items()):
            mac_str = ", ".join(sorted(macs))
            v       = vendor_lookup(list(macs)[0]) if macs else ""
            print(f"  {clr(ip, C.WHITE):<44} {clr(mac_str, C.YELLOW):<24} {clr(v, C.TEAL)}")
            all_export_rows.append({"table":"discovered","field":ip,"value":mac_str,"extra":v})

    if prefixes_info:
        section("Advertised Prefixes")
        print(f"  {clr('Router', C.CYAN):<42} {clr('Prefix', C.CYAN):<30} {clr('Flags', C.CYAN):<8} {clr('Valid/Pref (s)', C.CYAN)}")
        print(clr("  " + "─" * 110, C.DIM))
        for r, prefs in sorted(prefixes_info.items()):
            for p in prefs:
                flags_col = clr(p["flags"], C.LIME)
                print(f"  {clr(r, C.WHITE):<42} {clr(p['prefix'], C.YELLOW):<30} {flags_col:<8} {p['valid']}/{p['preferred']}")
                all_export_rows.append({"table":"prefix","field":r,"value":p["prefix"],"extra":f"flags={p['flags']} valid={p['valid']} pref={p['preferred']}"})

    if mtu_info:
        section("Advertised MTU")
        print(f"  {clr('Router', C.CYAN):<42} {clr('MTU', C.CYAN):<16} {clr('Note', C.CYAN)}")
        print(clr("  " + "─" * 80, C.DIM))
        for r, mtus in sorted(mtu_info.items()):
            mtu_set = sorted(set(mtus))
            note    = clr("⚠ below RFC 8200 minimum (1280)", C.RED) if any(m < 1280 for m in mtu_set) else clr("OK", C.LIME)
            print(f"  {clr(r, C.WHITE):<42} {', '.join(map(str, mtu_set)):<16} {note}")
            all_export_rows.append({"table":"mtu","field":r,"value":str(mtu_set),"extra":""})

    if rdnss_info:
        section("Recursive DNS Servers (RDNSS)")
        print(f"  {clr('Router', C.CYAN):<42} {clr('DNS Servers', C.CYAN):<52} {clr('Lifetime', C.CYAN)}")
        print(clr("  " + "─" * 110, C.DIM))
        for r, entries in sorted(rdnss_info.items()):
            for servers, lt in entries:
                print(f"  {clr(r, C.WHITE):<42} {clr(', '.join(servers), C.YELLOW):<52} {lt}s")
                all_export_rows.append({"table":"rdnss","field":r,"value":", ".join(servers),"extra":f"{lt}s"})

    if dnssl_info:
        section("DNS Search Lists (DNSSL)")
        print(f"  {clr('Router', C.CYAN):<42} {clr('Search Domains', C.CYAN):<52} {clr('Lifetime', C.CYAN)}")
        print(clr("  " + "─" * 110, C.DIM))
        for r, entries in sorted(dnssl_info.items()):
            for domains, lt in entries:
                print(f"  {clr(r, C.WHITE):<42} {clr(', '.join(domains), C.YELLOW):<52} {lt}s")
                all_export_rows.append({"table":"dnssl","field":r,"value":", ".join(domains),"extra":f"{lt}s"})

    if reachable_info or retrans_info:
        section("Router Timers")
        print(f"  {clr('Router', C.CYAN):<42} {clr('Reachable (ms)', C.CYAN):<24} {clr('Retrans (ms)', C.CYAN)}")
        print(clr("  " + "─" * 85, C.DIM))
        for r in sorted(set(reachable_info) | set(retrans_info)):
            reach   = reachable_info.get(r, "—")
            retrans = retrans_info.get(r, "—")
            print(f"  {clr(r, C.WHITE):<42} {str(reach):<24} {str(retrans)}")
            all_export_rows.append({"table":"timers","field":r,"value":str(reach),"extra":str(retrans)})

    prompt_export("NDP Passive Sniff", all_export_rows, all_columns)
