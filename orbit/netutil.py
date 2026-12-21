from __future__ import annotations

import socket

from .colours import C, clr
from .deps import conf, get_if_list

def pick_interface() -> str:
    ifaces = get_if_list()
    if not ifaces:
        return conf.iface
    if len(ifaces) == 1:
        return ifaces[0]
    print()
    print(clr("  ┌─ Available Interfaces", C.YELLOW + C.BOLD))
    for i, iface in enumerate(ifaces, 1):
        marker = clr("*", C.GREEN) if iface == conf.iface else " "
        print(f"  │  [{clr(str(i), C.CYAN)}] {marker} {clr(iface, C.WHITE)}")
    print()
    raw = input(clr(f"  [»] Select interface [default: {conf.iface}]: ", C.CYAN)).strip()
    if raw.isdigit():
        idx = int(raw) - 1
        if 0 <= idx < len(ifaces):
            return ifaces[idx]
    return conf.iface

# ═══════════════════════════════════════════════════════════════════════
#  REVERSE DNS
# ═══════════════════════════════════════════════════════════════════════
def rdns(ip: str, timeout=1.0) -> str:
    try:
        old  = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout)
        name = socket.gethostbyaddr(ip)[0]
        socket.setdefaulttimeout(old)
        return name
    except Exception:
        return ""
