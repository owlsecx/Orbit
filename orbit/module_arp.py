from __future__ import annotations

import ipaddress
from ipaddress import ip_network

from .colours import C, clr
from .deps import ARP, Ether, srp
from .export import prompt_export
from .netutil import pick_interface, rdns
from .oui import vendor_lookup
from .ui import err, print_header, section, spinner_start, spinner_stop, warn

def module_arp_scan():
    print_header("ARP Scan — IPv4 Host Discovery")

    target = input(clr("\n  [»] IPv4 target/range (e.g. 192.168.1.0/24): ", C.CYAN)).strip()
    if not target:
        err("No target specified.")
        return

    # validate input
    try:
        net = ip_network(target, strict=False)
    except ValueError:
        err(f"Invalid IPv4 target: {target}")
        return

    raw_t = input(clr("  [»] Timeout per probe in seconds [3]: ", C.CYAN)).strip()
    try:
        timeout = float(raw_t) if raw_t else 3.0
    except ValueError:
        timeout = 3.0

    do_rdns   = input(clr("  [»] Perform reverse DNS lookup? [y/N]: ", C.CYAN)).strip().lower() == "y"
    do_vendor = input(clr("  [»] Perform vendor (OUI) lookup? [y/N]: ", C.CYAN)).strip().lower() == "y"

    iface = pick_interface()

    section(f"Launching ARP scan → {target}  iface={iface}")

    arp_req = ARP(pdst=str(net))
    ether   = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet  = ether / arp_req

    stop_sp, t_sp = spinner_start(f"Scanning {target}  …")
    try:
        result  = srp(packet, iface=iface, timeout=timeout, verbose=0, retry=2)[0]
        devices_raw = [{"ip": rcv.psrc, "mac": rcv.hwsrc} for _, rcv in result]
    except Exception as e:
        spinner_stop(stop_sp, t_sp)
        err(f"ARP scan failed: {e}")
        return
    spinner_stop(stop_sp, t_sp)

    if not devices_raw:
        warn("No hosts responded.")
        return

    # enrich
    devices = []
    for d in sorted(devices_raw, key=lambda x: ipaddress.ip_address(x["ip"])):
        entry = {"ip": d["ip"], "mac": d["mac"]}
        if do_vendor:
            entry["vendor"] = vendor_lookup(d["mac"])
        if do_rdns:
            entry["hostname"] = rdns(d["ip"])
        devices.append(entry)

    # display
    section(f"Results — {len(devices)} host(s) found")
    columns = ["ip","mac"]
    header  = f"  {clr('IP Address', C.CYAN):<30} {clr('MAC Address', C.CYAN):<22}"
    if do_vendor:
        header += f" {clr('Vendor', C.CYAN):<30}"
        columns.append("vendor")
    if do_rdns:
        header += f" {clr('Hostname', C.CYAN)}"
        columns.append("hostname")
    print(header)
    print(clr("  " + "─" * (len(header)//2 + 20), C.DIM))

    for d in devices:
        line = f"  {clr(d['ip'], C.WHITE):<30} {clr(d['mac'], C.YELLOW):<22}"
        if do_vendor:
            line += f" {clr(d.get('vendor',''), C.TEAL):<30}"
        if do_rdns:
            line += f" {clr(d.get('hostname',''), C.DIM)}"
        print(line)

    prompt_export("ARP Scan", devices, columns)
