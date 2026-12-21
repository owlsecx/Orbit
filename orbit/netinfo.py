from __future__ import annotations

import subprocess

from .colours import C, clr
from .deps import conf, get_if_hwaddr, get_if_list
from .ui import print_header, section, warn

def module_network_info():
    print_header("Network Info — Local Interface Overview")

    print()
    ifaces = get_if_list()
    section("Detected Interfaces")
    print(f"  {clr('Interface', C.CYAN):<20} {clr('MAC Address', C.CYAN):<22} {clr('Status', C.CYAN)}")
    print(clr("  " + "─" * 65, C.DIM))
    for iface in ifaces:
        try:
            mac = get_if_hwaddr(iface)
        except Exception:
            mac = "??"
        active = clr("●  active", C.LIME) if iface == conf.iface else clr("○", C.DIM)
        print(f"  {clr(iface, C.WHITE):<20} {clr(mac, C.YELLOW):<22} {active}")

    # Try to get IP via ip addr or ifconfig
    section("IP Addresses (via ip addr)")
    try:
        result = subprocess.run(
            ["ip", "-brief", "addr"], capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            for line in result.stdout.strip().split("\n"):
                parts = line.split()
                if len(parts) >= 3:
                    iface  = parts[0]
                    state  = parts[1]
                    addrs  = parts[2:]
                    scolor = C.LIME if state == "UP" else C.RED
                    print(f"  {clr(iface, C.WHITE):<20} {clr(state, scolor):<10} {clr(' '.join(addrs), C.YELLOW)}")
        else:
            warn("ip command failed.")
    except Exception as e:
        warn(f"Could not run 'ip addr': {e}")

    # Default gateway
    section("Default Gateway")
    try:
        result = subprocess.run(
            ["ip", "route", "show", "default"], capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0 and result.stdout.strip():
            print(f"  {clr(result.stdout.strip(), C.YELLOW)}")
        else:
            warn("No default gateway found.")
    except Exception as e:
        warn(f"Could not query route: {e}")

    # DNS servers
    section("DNS Resolvers  (/etc/resolv.conf)")
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                line = line.strip()
                if line.startswith("nameserver"):
                    print(f"  {clr('→', C.CYAN)} {clr(line, C.YELLOW)}")
    except Exception:
        warn("Cannot read /etc/resolv.conf")

    print()
