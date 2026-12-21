from __future__ import annotations

from pathlib import Path

_OUI_CACHE: dict = {}

def _load_oui_db():
    """Try to load OUI database from common system paths."""
    candidates = [
        "/usr/share/nmap/nmap-mac-prefixes",
        "/usr/share/arp-scan/ieee-oui.txt",
        "/var/lib/ieee-data/oui.csv",
        "/usr/share/wireshark/manuf",
    ]
    for path in candidates:
        p = Path(path)
        if p.exists():
            try:
                with open(p, "r", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        parts = line.split(None, 2)
                        if len(parts) >= 2:
                            key = parts[0].upper().replace("-", "").replace(":", "")[:6]
                            _OUI_CACHE[key] = parts[-1] if len(parts) > 2 else parts[1]
                return True
            except Exception:
                continue
    return False

_OUI_LOADED = _load_oui_db()

def vendor_lookup(mac: str) -> str:
    if not mac or mac in ("??", ""):
        return "Unknown"
    key = mac.upper().replace(":", "").replace("-", "")[:6]
    return _OUI_CACHE.get(key, "Unknown")
