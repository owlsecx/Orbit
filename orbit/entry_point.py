from __future__ import annotations

import argparse
import sys

from .colours import C, clr
from .constants import VERSION, WEBSITE
from .menu import main_menu
from .ui import err


def main():
    ap = argparse.ArgumentParser(
        prog="Orbit",
        description="Strategic Network Reconnaissance — ARP, IPv6 NDP, RA options, port scan, vendor ID.",
    )
    ap.add_argument("-V", "--version", action="version", version=f"Orbit {VERSION}")
    ap.parse_args()
    try:
        main_menu()
    except KeyboardInterrupt:
        print(clr(f"\n\n  [✔] ORBIT stopped by user. — {WEBSITE}\n", C.YELLOW))
    except EOFError:
        print(clr(f"\n\n  [✔] Thank you for using ORBIT. — {WEBSITE}\n", C.GREEN))
        sys.exit(0)
    except Exception as e:
        err(f"Unhandled exception: {e}")
        raise
