<h1 align="center">🦉 Orbit</h1>

<p align="center"><b>Strategic Network Reconnaissance</b><br/>
ARP scan · IPv6 NDP active & passive · RA option extraction · OS fingerprint · vendor lookup · port scan · export</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000" alt="Category ORecon"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-2.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/Orbit/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY.** Scan only networks you own or are explicitly
> permitted to assess. The live scan modules require **root** and **scapy**.

## 📌 Overview

ORBIT is a **network reconnaissance console** for layer-2/3 discovery. It runs an
**ARP sweep** for IPv4 hosts, **IPv6 NDP** discovery both **actively** (neighbor
solicitation across a prefix) and **passively** (sniffing NS/NA/RA) with
**Router-Advertisement option extraction** (prefix, MTU, RDNSS, DNSSL), basic
**OS fingerprinting**, **MAC vendor lookup**, a **TCP port scanner** with
**banner grabbing**, local **network info**, and an **IPv6/NDP calculator**
(EUI-64 link-local, solicited-node multicast and MAC). Results export to **TXT /
JSON / CSV / HTML**. It runs as an interactive console.

## 💭 Why I built this

Mapping a segment usually means `arp-scan` for IPv4, a separate dance for IPv6
neighbor discovery, `nmap` for ports, and manual EUI-64 / solicited-node math
when something looks off. I wanted one console that sweeps IPv4 and IPv6
(actively and passively), pulls apart Router Advertisements, scans ports and
grabs banners, looks up vendors, and can do the IPv6 address math on the spot —
then exports a clean report.

## ✨ Features

- **IPv4** — ARP broadcast sweep with vendor lookup and reverse DNS
- **IPv6** — active NDP (neighbor solicitation) and passive NS/NA/RA sniffing with RA option extraction
- **Ports** — TCP connect scan with banner grabbing (common / web / db / all port sets)
- **Info** — local interfaces, IPs, gateway and DNS
- **Calc** — EUI-64 link-local, solicited-node multicast & MAC from a MAC
- **Export** — TXT / JSON / CSV / HTML
- Interactive console TUI with built-in help

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Python packages:** `scapy`

## 📥 Install

```bash
git clone https://github.com/owlsecx/Orbit.git
cd Orbit
pip install .              # installs the `Orbit` command + scapy
pip install '.[progress]'  # optional: tqdm progress bars
# or: python3 -m orbit
```

Requires **scapy** and **root** for the live scan modules; **tqdm** is optional.

## 🚀 Usage

```bash
sudo Orbit     # interactive console (live modules need root)
```

## 🗂️ Project layout

A Python package (`orbit/`): `deps`, `colours`, `constants`, `banner_help`,
`ui`, `oui`, `netutil`, `export`, `ipv6util`, `module_arp`, `module_ndp`,
`portscan`, `netinfo`, `ipv6calc`, `menu` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/Orbit/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v2.0 only](LICENSE) (SPDX: `GPL-2.0-only`).
