from __future__ import annotations

import logging

# ── Suppress scapy warnings before import ────────────────────────────
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.all import (
    ARP, Ether, srp, conf, get_if_hwaddr, get_if_list,
    IPv6, ICMPv6ND_NS, ICMPv6ND_NA, ICMPv6ND_RA,
    ICMPv6NDOptSrcLLAddr, ICMPv6NDOptPrefixInfo,
    ICMPv6NDOptMTU, ICMPv6NDOptRDNSS, ICMPv6NDOptDNSSL,
    sniff, TCP, UDP, IP, ICMP, sr1
)

try:
    from tqdm import tqdm
    HAS_TQDM = True
except ImportError:
    HAS_TQDM = False
    tqdm = None
