from __future__ import annotations

import socket
import threading
from concurrent.futures import ThreadPoolExecutor

from .colours import C, clr
from .export import prompt_export
from .ui import err, info, ok, print_header, section, warn

_COMMON_PORTS = {
    21:"FTP", 22:"SSH", 23:"Telnet", 25:"SMTP", 53:"DNS",
    80:"HTTP", 110:"POP3", 111:"RPC", 135:"MSRPC", 139:"NetBIOS",
    143:"IMAP", 443:"HTTPS", 445:"SMB", 993:"IMAPS", 995:"POP3S",
    1723:"PPTP", 3306:"MySQL", 3389:"RDP", 5900:"VNC", 8080:"HTTP-Alt",
}
_WEB_PORTS    = [80,443,8080,8443,3000,8888,8008,4443]
_DB_PORTS     = [3306,5432,1433,1521,27017,6379,5984,9200]
_ALL_PORTS    = list(range(1, 65536))

def _grab_banner(host: str, port: int, timeout=2) -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        s.send(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = s.recv(256).decode(errors="ignore").split("\n")[0].strip()
        s.close()
        return banner[:80] if banner else ""
    except Exception:
        return ""

def _tcp_connect_scan(host: str, port: int, timeout: float) -> bool:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((host, port))
        s.close()
        return result == 0
    except Exception:
        return False

def module_port_scan():
    print_header("Port Scan — TCP Connect Scan")

    target = input(clr("\n  [»] Target host/IP: ", C.CYAN)).strip()
    if not target:
        err("No target.")
        return

    # resolve hostname
    try:
        resolved = socket.gethostbyname(target)
    except socket.gaierror:
        err(f"Cannot resolve: {target}")
        return

    if resolved != target:
        info(f"Resolved {target} → {resolved}")

    print()
    print(clr("  ┌─ Port Range Profile", C.YELLOW + C.BOLD))
    profiles = [
        ("T", "Top-20",  "Common services recon"),
        ("W", "Web",     "HTTP/HTTPS variants"),
        ("D", "Database","MySQL, PG, MSSQL …"),
        ("A", "All",     "1–65535 (slow!)"),
        ("C", "Custom",  "Enter ports/range manually"),
    ]
    for k, name, desc in profiles:
        print(f"  │  [{clr(k, C.ORANGE)}]  {clr(name, C.WHITE):<14} {clr('— '+desc, C.DIM)}")
    print()
    profile = input(clr("  [»] Select profile [T]: ", C.CYAN)).strip().upper() or "T"

    if profile == "T":
        ports = list(_COMMON_PORTS.keys())
    elif profile == "W":
        ports = _WEB_PORTS
    elif profile == "D":
        ports = _DB_PORTS
    elif profile == "A":
        ports = _ALL_PORTS
    elif profile == "C":
        raw_ports = input(clr("  [»] Ports (e.g. 22,80,443 or 1-1024): ", C.CYAN)).strip()
        ports = []
        for part in raw_ports.split(","):
            part = part.strip()
            if "-" in part:
                a, b = part.split("-", 1)
                try:
                    ports.extend(range(int(a), int(b)+1))
                except ValueError:
                    pass
            elif part.isdigit():
                ports.append(int(part))
    else:
        ports = list(_COMMON_PORTS.keys())

    raw_t   = input(clr("  [»] Connect timeout per port [0.5]: ", C.CYAN)).strip()
    try:
        timeout = float(raw_t) if raw_t else 0.5
    except ValueError:
        timeout = 0.5

    do_banner = input(clr("  [»] Grab service banners? [y/N]: ", C.CYAN)).strip().lower() == "y"

    section(f"Scanning {clr(target, C.WHITE)} ({clr(str(len(ports)), C.ORANGE)} ports)  timeout={timeout}s")

    open_ports = []
    lock       = threading.Lock()

    def scan_port(port):
        if _tcp_connect_scan(resolved, port, timeout):
            svc    = _COMMON_PORTS.get(port, "unknown")
            banner = _grab_banner(resolved, port) if do_banner else ""
            with lock:
                open_ports.append({"port": port, "protocol": "TCP", "service": svc, "banner": banner})
                print(f"  {clr('OPEN', C.LIME):<10} {clr(str(port)+'/TCP', C.WHITE):<16} "
                      f"{clr(svc, C.YELLOW):<16} {clr(banner, C.DIM)}")

    # Concurrent scan with a bounded thread pool (clean join semantics)
    workers = min(200, max(1, len(ports)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(scan_port, ports))

    print()
    if open_ports:
        ok(f"{len(open_ports)} open port(s) found on {target}")
        for entry in sorted(open_ports, key=lambda x: x["port"]):
            entry["host"] = target
        prompt_export("Port Scan", sorted(open_ports, key=lambda x: x["port"]),
                      ["host","port","protocol","service","banner"])
    else:
        warn("No open ports found in scanned range.")
