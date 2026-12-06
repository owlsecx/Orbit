<h1 align="center">🦉 Orbit</h1>

<p align="center"><b>Strategic Network Reconnaissance (ARP · IPv6 NDP · Port Scan)</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OReconnaissance-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/Orbit/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use Orbit only on systems and networks you own
> or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **Orbit is fully open source.** The complete source code is published in
> this repository under the GNU GPL-2.0. Nothing is hidden: read it, build it, audit it.

Orbit is a TUI network reconnaissance toolkit for authorised assessments. It combines IPv4 ARP scanning, IPv6 NDP probing (active and passive) with RA option extraction, vendor identification, TCP port scanning, network-info helpers and flexible TXT / JSON / CSV export.

---

## 💭 Why I built this

I wanted one TUI that covers the IPv4 ARP and IPv6 NDP discovery paths I actually run at the start of an internal assessment, with a clean export at the end of every scan — without pulling in a full recon suite.

— Khaled.s.Haddad

---
## ✨ Features

- ARP Scan — Layer-2 IPv4 discovery with vendor OUI lookup and reverse DNS
- NDP Active Scan — ICMPv6 Neighbor Solicitation across an IPv6 prefix
- NDP Passive Sniff — capture NS / NA / RA with prefix, MTU, RDNSS and DNSSL extraction
- Port Scan — TCP connect scan with Top-20 / Web / Database / All / Custom profiles
- Network Info and IPv6 / NDP calculators (EUI-64, solicited-node multicast)
- Per-scan export to TXT / JSON / CSV (or all three)

---

## ⚙️ Requirements

- **Linux**
- From source: Python 3.8+ and [Scapy](https://scapy.net/) (`pip install scapy`)
- Live capture / raw sockets typically need **root** (`sudo`)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `Orbit` from the
[v1.0 release](https://github.com/owlsecx/Orbit/releases/tag/v1.0):

```bash
chmod +x Orbit
sudo ./Orbit
```

**From source:**

```bash
git clone https://github.com/owlsecx/Orbit.git
cd Orbit
pip install scapy
sudo python3 Orbit.py
```

---

## 🚀 Usage

Orbit is interactive and requires root. Running without root prints the privilege error and exits; there are no CLI flags beyond the interactive menu:

```bash
sudo ./Orbit
./Orbit --help
```

---

## 🗂️ Project layout

```
Orbit.py     single-file source (ARP / NDP / port-scan TUI)
LICENSE        GNU GPL-2.0 (verbatim)
```

---

## 🔍 Transparency

Orbit is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
This tool links against [Scapy](https://scapy.net/) (GPL-2.0), so the tool as a
whole is distributed under GPL-2.0.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/Orbit/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

Orbit is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v2.0](LICENSE).

This tool links against Scapy (GPL-2.0), so the tool as a whole is distributed
under GPL-2.0. Its full source code is published in this repository (`Orbit.py`).

> Other OwlSec tools are separate, independent programs and remain under their
> own licences. This licence applies only to this repository.
