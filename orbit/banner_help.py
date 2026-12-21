from __future__ import annotations

from .colours import C, clr
from .constants import AUTHOR, VERSION, WEBSITE

def banner():
    print(clr(r"""
   ██████╗ ██████╗ ██████╗ ██╗████████╗
  ██╔═══██╗██╔══██╗██╔══██╗██║╚══██╔══╝
  ██║   ██║██████╔╝██████╔╝██║   ██║
  ██║   ██║██╔══██╗██╔══██╗██║   ██║
  ╚██████╔╝██║  ██║██████╔╝██║   ██║
   ╚═════╝ ╚═╝  ╚═╝╚═════╝ ╚═╝  ╚═╝
""", C.CYAN))
    print(clr(f"        Strategic Network Reconnaissance  v{VERSION}", C.MAGENTA, C.BOLD))
    print(clr("   ARP | IPv6 NDP | RA Options | Port Scan | Vendor ID", C.WHITE))
    print()
    print(clr("  Author  : ", C.DIM, C.WHITE) + clr(AUTHOR, C.CYAN) +
          clr("   |   Website : ", C.DIM, C.WHITE) + clr(WEBSITE, C.CYAN))
    print(clr("─" * 68, C.CYAN))
    print()

# ═══════════════════════════════════════════════════════════════════════
#  HELP  (rich, full-featured)
# ═══════════════════════════════════════════════════════════════════════
def show_help():
    W = 66

    def top():    print(clr("╔" + "═"*W + "╗", C.CYAN))
    def bot():    print(clr("╚" + "═"*W + "╝", C.CYAN))
    def div():    print(clr("╠" + "═"*W + "╣", C.CYAN))
    def mid():    print(clr("║" + " "*W + "║", C.CYAN))
    def row(txt, color=C.WHITE, indent=0):
        pad  = " " * indent
        line = pad + txt
        fill = W - len(line)
        if fill < 0:
            line = line[:W]
            fill = 0
        print(clr("║", C.CYAN) + clr(line, color) + " "*fill + clr("║", C.CYAN))
    def hdr(title):
        div()
        row(f"  ◈  {title}", C.YELLOW + C.BOLD)
        mid()

    top()
    title_txt = f"  ORBIT v{VERSION}  —  Help & Usage Reference"
    fill = W - len(title_txt)
    print(clr("║", C.CYAN) + clr(title_txt, C.BOLD + C.CYAN) + " "*max(fill,0) + clr("║", C.CYAN))
    author_txt = f"  {AUTHOR}  |  {WEBSITE}"
    fill2 = W - len(author_txt)
    print(clr("║", C.CYAN) + clr(author_txt, C.DIM + C.WHITE) + " "*max(fill2,0) + clr("║", C.CYAN))
    mid()

    # ── DESCRIPTION ──────────────────────────────────────────
    hdr("DESCRIPTION")
    for line in [
        "ORBIT is a professional-grade network reconnaissance toolkit",
        "designed for authorized network security assessments. It combines",
        "IPv4 ARP scanning, IPv6 NDP probing (active & passive), RA option",
        "extraction, vendor identification, port scanning, and flexible",
        "result export — all within a single TUI-driven interface.",
    ]:
        row(f"    {line}", C.WHITE)
    mid()

    # ── MAIN MENU ─────────────────────────────────────────────
    hdr("MAIN MENU OPTIONS")
    opts = [
        ("[1]", "ARP Scan          ", "Discover IPv4 hosts via ARP broadcast"),
        ("[2]", "NDP Active Scan   ", "Send NS probes to an IPv6 prefix range"),
        ("[3]", "NDP Passive Sniff ", "Listen for NS / NA / RA messages"),
        ("[4]", "Port Scan         ", "TCP/UDP port scan on discovered hosts"),
        ("[5]", "Network Info      ", "Show local interfaces and gateway info"),
        ("[H]", "Help              ", "This help page"),
        ("[0]", "Exit              ", "Quit ORBIT"),
    ]
    for key, name, desc in opts:
        row(f"    {clr(key, C.ORANGE)}{clr('  '+name, C.WHITE)}{clr('— '+desc, C.DIM)}", C.RESET)
    mid()

    # ── ARP SCAN ──────────────────────────────────────────────
    hdr("MODULE 1 — ARP SCAN")
    for line in [
        "Sends Layer-2 ARP broadcast requests across a target IPv4 range.",
        "Returns IP→MAC mapping for all responding hosts, with vendor",
        "OUI lookup (first 3 octets of MAC) when possible.",
        "",
        "  Input   :  CIDR range  (e.g. 192.168.1.0/24)",
        "  Timeout :  Configurable retry timeout (default 3s)",
        "  Extras  :  Reverse DNS, vendor lookup per host",
    ]:
        row(f"    {line}", C.WHITE)
    mid()

    # ── NDP ACTIVE ────────────────────────────────────────────
    hdr("MODULE 2 — NDP ACTIVE SCAN")
    for line in [
        "Sends ICMPv6 Neighbor Solicitation (NS) packets to each host",
        "in a target IPv6 prefix. Parses Neighbor Advertisement (NA)",
        "replies to extract IPv6 addresses and MAC addresses.",
        "",
        "  Input   :  IPv6 prefix  (e.g. 2001:db8::/120)",
        "  Limit   :  First 200 hosts in the prefix",
        "  Extras  :  EUI-64 link-local computation, vendor lookup",
    ]:
        row(f"    {line}", C.WHITE)
    mid()

    # ── NDP PASSIVE ───────────────────────────────────────────
    hdr("MODULE 3 — NDP PASSIVE SNIFF")
    for line in [
        "Passively captures ICMPv6 NDP traffic on the selected interface.",
        "Extracts rich data from Router Advertisements (RA) including:",
        "",
        "  • Advertised Prefixes (with flags, valid/preferred lifetime)",
        "  • Path MTU (with sub-1280 warning per RFC 8200)",
        "  • RDNSS — Recursive DNS server list + lifetimes",
        "  • DNSSL — DNS search domain list + lifetimes",
        "  • Router timers (Reachable time, Retransmit timer)",
        "",
        "  Duration:  Configurable (default 60 seconds)",
        "  Filter  :  BPF icmp6 targeting RA/NS/NA type codes",
    ]:
        row(f"    {line}", C.WHITE)
    mid()

    # ── PORT SCAN ─────────────────────────────────────────────
    hdr("MODULE 4 — PORT SCAN")
    for line in [
        "TCP connect scan against a target host.",
        "Supports custom port ranges or common preset profiles:",
        "",
        "  [T]  Top-20 common ports  (fast recon)",
        "  [W]  Web ports            (80,443,8080,8443,3000,8888)",
        "  [D]  Database ports       (3306,5432,1433,27017,6379)",
        "  [A]  All ports            (1–65535, slow)",
        "  [C]  Custom range         (e.g. 22,80,443 or 1-1024)",
        "",
        "  Each open port shows: port, protocol, banner (if grabbed)",
    ]:
        row(f"    {line}", C.WHITE)
    mid()

    # ── EXPORT ────────────────────────────────────────────────
    hdr("EXPORT OPTIONS  (after each scan)")
    for line in [
        "After every scan you will be prompted to save results.",
        "Choose from the following formats:",
        "",
        "  [1]  TXT   — Human-readable plain text report",
        "  [2]  JSON  — Machine-readable structured data",
        "  [3]  CSV   — Spreadsheet-compatible table",
        "  [4]  All   — Export all three formats simultaneously",
        "  [0]  Skip  — Do not save, return to menu",
        "",
        "  Output path:  Chosen by the user (prompted at runtime)",
    ]:
        row(f"    {line}", C.WHITE)
    mid()

    # ── INTERFACE ─────────────────────────────────────────────
    hdr("INTERFACE SELECTION")
    for line in [
        "Most modules auto-detect the default interface via Scapy.",
        "When multiple interfaces are present, ORBIT presents a",
        "numbered list and lets you choose before scanning.",
    ]:
        row(f"    {line}", C.WHITE)
    mid()

    # ── NOTES ─────────────────────────────────────────────────
    hdr("LEGAL & REQUIREMENTS")
    for line in [
        clr("  ⚠  Requires root / Administrator privileges.",          C.ORANGE),
        clr("  ⚠  Use ONLY on networks you own or are authorized to",  C.ORANGE),
        clr("     test. Unauthorized scanning is illegal.",             C.RED),
        clr("  ✔  Tested on Debian-based Linux distributions.",        C.LIME),
        clr("  ✔  Dependencies: scapy, tqdm  (pip3 install scapy tqdm)", C.LIME),
    ]:
        row(f"    {line}", C.RESET)
    mid()
    bot()
    print()
