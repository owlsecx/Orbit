from __future__ import annotations

import os
import signal
import sys
import time

from .banner_help import banner, show_help
from .colours import C, clr
from .constants import WEBSITE
from .deps import conf
from .ipv6calc import module_ipv6_calc
from .module_arp import module_arp_scan
from .module_ndp import module_ndp_active, module_ndp_passive
from .netinfo import module_network_info
from .portscan import module_port_scan
from .ui import clear, err, pause

def main_menu():
    # Privilege check
    if os.getuid() != 0:
        banner()
        err("ORBIT requires ROOT privileges.  Run with: sudo Orbit")
        sys.exit(1)

    # Suppress scapy conf verbosity
    conf.verb = 0

    signal.signal(signal.SIGINT, lambda s, f: (
        print(clr("\n\n  [✔] ORBIT interrupted. — owlsec.org\n", C.YELLOW)),
        sys.exit(0)
    ))

    while True:
        clear()
        banner()

        items = [
            ("1", "ARP Scan         ", "Discover IPv4 hosts via ARP broadcast",       C.GREEN),
            ("2", "NDP Active Scan  ", "Send NS probes to an IPv6 prefix range",       C.GREEN),
            ("3", "NDP Passive Sniff", "Listen for NS / NA / RA messages",             C.GREEN),
            ("4", "Port Scan        ", "TCP connect scan on a target host",            C.ORANGE),
            ("5", "Network Info     ", "Local interfaces, IPs, gateway, DNS",          C.BLUE),
            ("6", "IPv6/NDP Calc    ", "EUI-64, solicited-node multicast & MAC",       C.BLUE),
        ]
        for num, name, desc, c in items:
            print(f"  {clr(f'[{num}]', c):<8} {clr(name, C.WHITE)} {clr('─ ' + desc, C.DIM)}")
        print()
        print(f"  {clr('[H]', C.YELLOW):<8} {clr('Help             ', C.WHITE)} {clr('─ Full usage & protocol reference', C.DIM)}")
        print(f"  {clr('[0]', C.RED):<8} {clr('Exit', C.WHITE)}")
        print()
        print(clr("─" * 68, C.CYAN))

        choice = input(clr("\n  [»] Select option: ", C.CYAN)).strip().upper()

        if choice == "0":
            print(clr(f"\n  [✔] Thank you for using ORBIT. — {WEBSITE}\n", C.GREEN))
            sys.exit(0)
        elif choice == "H":
            clear(); banner(); show_help(); pause()
        elif choice == "1":
            module_arp_scan();     pause()
        elif choice == "2":
            module_ndp_active();   pause()
        elif choice == "3":
            module_ndp_passive();  pause()
        elif choice == "4":
            module_port_scan();    pause()
        elif choice == "5":
            module_network_info(); pause()
        elif choice == "6":
            module_ipv6_calc();    pause()
        else:
            err("Invalid option. Type H for help.")
            time.sleep(1)
