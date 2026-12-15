<div align="center">

# 🛡️ Local DNS Sinkhole & Ad Blocker Utility

**A 100% Local Windows 10/11 RFC 1035 DNS Resolver, Ad/Telemetry Sinkhole & Query Analytics Studio**

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011-0078D4?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/aniket296/local-dns-sinkhole-utility)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Protocol](https://img.shields.io/badge/DNS-Pure--Python%20RFC%201035-38BDF8?style=for-the-badge)](#resolution-pipeline)
[![Privacy](https://img.shields.io/badge/Privacy-100%25%20Local%20Sinkhole-F43F5E?style=for-the-badge)](#why-this-exists)
[![Dependencies](https://img.shields.io/badge/DNS%20Deps-Zero%20External%20Libs-22C55E?style=for-the-badge)](#tech-stack)
[![Packaging](https://img.shields.io/badge/Packaging-PyInstaller%20%2B%20Inno%20Setup-F59E0B?style=for-the-badge)](#quickstart-guide)
[![License](https://img.shields.io/badge/License-MIT-94A3B8?style=for-the-badge)](#license)

</div>

---

## 🎯 Why This Exists

Browser extensions only filter traffic inside a single web browser. Meanwhile, desktop apps, Electron shells, games, and OS background services continuously phone home to advertising networks, telemetry endpoints, and tracking beacons over standard DNS.

**Local DNS Sinkhole & Ad Blocker Utility** intercepts domain resolution at the **resolver layer** on your own Windows machine:
- **System-Wide Protection:** Blocks ads, trackers, telemetry, and malware domains before a TCP/HTTPS connection is ever opened.
- **Sub-Millisecond Local Speed:** Sinkholed responses (`0.0.0.0` / `::` or `NXDOMAIN`), static local overrides, and TTL-cached answers return in under `1 ms`.
- **Zero Cloud Query Logging:** Everything runs 100% locally in pure Python stdlib networking (`socket`, `struct`, `threading`) with full transparency and forensic CSV/JSON audit exports.

---

## 🔀 Resolution Pipeline

```text
Incoming UDP DNS Query (127.0.0.1:53 or 127.0.0.1:5353)
        │
        ▼
┌────────────────────────────────────┐
│ 1. RFC 1035 Wire-Format Parser     │  ← Validates header, decodes QNAME + 0xC0 pointers,
│    (Cyclic-Pointer DoS Protected)  │    drops malformed/truncated packets safely
└─────────────────┬──────────────────┘
                  │
                  ▼
┌────────────────────────────────────┐
│ 2. Local Static DNS Overrides      │  ── Match ──▶ Synthesize A / AAAA (e.g. dev.local -> 127.0.0.1)
└─────────────────┬──────────────────┘
                  │ Miss
                  ▼
┌────────────────────────────────────┐
│ 3. O(1) Allowlist Precedence Check │  ── Match ──▶ Bypass Blocklist (Allow Override)
└─────────────────┬──────────────────┘
                  │ Miss
                  ▼
┌────────────────────────────────────┐
│ 4. Suffix/Wildcard Blocklist Engine│  ── Match ──▶ Sinkhole Reply (0.0.0.0 / :: or NXDOMAIN)
│    (Ads / Telemetry / Malware)     │
└─────────────────┬──────────────────┘
                  │ Miss
                  ▼
┌────────────────────────────────────┐
│ 5. Thread-Safe LRU + TTL Cache     │  ── Hit ────▶ Rewrite TXID & Return in <1 ms
└─────────────────┬──────────────────┘
                  │ Miss
                  ▼
┌────────────────────────────────────┐
│ 6. Upstream UDP Forwarder          │  ── Reply ──▶ Parse Answer/TTL, Store in Cache & Return
│    (1.1.1.1 / 8.8.8.8 / 9.9.9.9 /  │               (or SERVFAIL on timeout)
│     Offline Lab Mode)              │
└────────────────────────────────────┘
```

---

## ✨ Key Features

- **Pure-Python RFC 1035 Wire Codec & Dual-Port UDP Server:** Parses `A`, `AAAA`, `CNAME`, `TXT`, `MX`, `PTR`, `SRV`, `HTTPS`, and `ANY` queries with RFC 1035 pointer compression (`0xC0`) and cyclic-pointer loop protection. Binds `127.0.0.1:53` when run as Administrator and falls back cleanly to `127.0.0.1:5353` in Standard User mode without crashing.
- **Suffix/Wildcard Blocklist + Hosts/Adblock Importer + Allowlist Precedence:** Blocking `doubleclick.net` automatically blocks `sub.doubleclick.net`. Ships with a curated offline starter list (`Ads`, `Telemetry`, `Malware`), imports standard `hosts` (`0.0.0.0 domain`) and Adblock (`||domain^`) files, and enforces an O(1) **Allowlist** that always overrides block rules.
- **Thread-Safe LRU + TTL Response Cache:** Caches upstream answers keyed by `(qname, qtype)` respecting minimum record TTLs and rewrites 2-byte transaction IDs (`TXID`) on cache hits.
- **Local Static DNS Overrides:** Map custom local hostnames (pre-seeded with `sinkhole.local -> 127.0.0.1` and `dev.local -> 127.0.0.1`) to IPv4 or IPv6 addresses.
- **Deep Void-Graphite & Cyber Ice-Crimson Studio UI:**
  - **5 Live Telemetry KPI Cards:** Total Queries, Queries Blocked (`%`), Cache Hit Rate, Avg Latency (`ms`), and Active Filter Rules.
  - **Pure-Tkinter `tk.Canvas` Charts:** Responsive **60-Second Allowed vs. Sinkholed Timeline** and **Top 6 Blocked Domains** horizontal bar chart.
  - **4-Tab Operations Workspace:** Live Query Log (with one-click Allow/Block), Blocklist & Allowlist Manager, Local Static DNS Records, and Built-In UDP Query Tester + Safe Windows DNS Setup Guide.
- **One-Click Mixed-Traffic Burst Simulator:** Auto-starts in Offline Lab Mode if stopped and sends 24 genuine UDP DNS queries to demonstrate local overrides, sinkholing, and TTL cache hits offline.
- **Forensic Audit Exports:** Export UTF-8-SIG **Query Log CSV** (Excel-ready) and structured **DNS Forensic Audit JSON**.

---

## 🔐 Windows Port 53 Privilege & Safe Revert Note

> **Safety First:** This utility **never** silently modifies your Windows network adapter settings.

- **Standard User Mode (`127.0.0.1:5353`):** Run normally without elevation to test, inspect, simulate traffic, and query via `nslookup -port=5353 doubleclick.net 127.0.0.1`.
- **Administrator Mode (`127.0.0.1:53`):** Right-click and **Run as administrator** to bind standard DNS port `53` for system-wide Windows DNS interception.
- **Applying & Reverting Windows DNS Safely:** Open Tab 4 (**Query Tester & Windows DNS Setup**) for copyable `netsh` commands:
  ```bat
  :: Point Wi-Fi DNS to your local sinkhole (Admin Command Prompt)
  netsh interface ip set dns name="Wi-Fi" static 127.0.0.1
  ipconfig /flushdns

  :: Revert cleanly back to automatic DHCP DNS anytime
  netsh interface ip set dns name="Wi-Fi" dhcp
  ipconfig /flushdns
  ```

---

## 🏗️ Architecture & Directory Tree

```text
local-dns-sinkhole-utility/
├── .env.example                 # Isolated runtime configuration defaults
├── pyproject.toml               # Project metadata, runtime & dev dependencies
├── requirements.txt             # Minimal runtime deps (Pillow, python-dotenv)
├── run_local.bat                # One-click Windows local source launcher
├── build_windows.spec           # PyInstaller standalone .exe specification
├── assets/
│   └── app_icon.ico             # Multi-resolution (16/32/48/256px) Void-Graphite shield icon
├── installer/
│   └── setup.iss                # Inno Setup 6 Windows installer script
├── scripts/
│   ├── generate_icon.py         # Programmatic Pillow .ico generator
│   ├── build_exe.bat            # pytest -> icon -> PyInstaller pipeline
│   └── build_installer.bat      # build_exe -> Inno Setup (with graceful fallback)
├── src/
│   ├── main.py                  # High-DPI Windows entry point
│   ├── core/
│   │   ├── dns_codec.py         # Pure-Python RFC 1035 parser & binary response builder
│   │   ├── blocklist_engine.py  # O(1) suffix/wildcard blocklist, allowlist & file importer
│   │   ├── ttl_cache.py         # Thread-safe OrderedDict LRU + TTL cache with TXID rewrite
│   │   ├── dns_server.py        # Threaded UDP server with port 53 -> 5353 fallback
│   │   ├── traffic_simulator.py # Genuine UDP query tester & mixed-traffic burst simulator
│   │   └── log_exporter.py      # UTF-8-SIG CSV & structured forensic JSON exporters
│   ├── gui/
│   │   ├── app.py               # Thread-safe Tkinter studio coordinator & persistence bridge
│   │   ├── styles.py            # Deep Void-Graphite & Cyber Ice-Crimson ttk theme
│   │   └── components/
│   │       ├── toolbar.py       # Resolver controls, upstream/sinkhole selectors & port badge
│   │       ├── kpi_strip.py     # 5 elevated live telemetry KPI cards
│   │       ├── dns_charts.py    # Native tk.Canvas 60s rolling timeline & top blocked bars
│   │       └── dns_tabs.py      # 4-tab Query Log, Rules, Local DNS & Tester/netsh guide
│   ├── models/
│   │   └── dns_models.py        # Strongly-typed dataclasses & enums
│   └── utils/
│       ├── config.py            # .env loader & atomic ~/.local_dns_sinkhole/rules.json store
│       ├── windows_dns.py       # Admin check, UDP port probe & copyable netsh commands
│       └── logger.py            # Rotating file logger + GUI status queue handler
└── tests/
    ├── conftest.py              # Loopback UDP server (port 0, offline mode) pytest fixtures
    ├── test_dns_codec.py        # RFC 1035 parser, pointer compression & DoS tests
    ├── test_blocklist_and_cache.py # Suffix rules, allowlist, file import, TTL & LRU tests
    └── test_server_and_exporters.py # End-to-end UDP server, fallback, burst & export tests
```

---

## 🚀 Quickstart Guide

### Option 1: Windows Installer (End Users)
1. Download `LocalDnsSinkhole_Setup.exe` from **GitHub Releases**.
2. Run the installer (creates Start Menu entry, optional Desktop shortcut, and Control Panel uninstaller).
3. Launch **Local DNS Sinkhole & Ad Blocker Utility** and click **🧪 Simulate Traffic Burst** or **▶ Start Resolver**.

### Option 2: One-Click Local Source Launcher (`run_local.bat`)
```bat
git clone https://github.com/aniket296/local-dns-sinkhole-utility.git
cd local-dns-sinkhole-utility
run_local.bat
```
`run_local.bat` automatically creates `.venv`, installs `requirements.txt`, generates `assets\app_icon.ico` if missing, and launches the studio.

### Option 3: Developer Terminal Setup
```powershell
git clone https://github.com/aniket296/local-dns-sinkhole-utility.git
cd local-dns-sinkhole-utility
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m src.main
```

### Option 4: Rebuilding the Standalone `.exe` & Windows Installer
```bat
:: Build dist\LocalDnsSinkhole.exe (runs pytest + icon generator + PyInstaller)
scripts\build_exe.bat

:: Build dist_installer\LocalDnsSinkhole_Setup.exe (requires Inno Setup 6; exits cleanly if absent)
scripts\build_installer.bat
```

---

## 🧰 Tech Stack & Verification

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **DNS Protocol & Networking** | Python 3.11+ Stdlib (`socket`, `struct`, `threading`, `concurrent.futures`) | Pure-Python RFC 1035 binary UDP codec & multi-threaded resolver |
| **Desktop Studio UI** | Native `tkinter` / `ttk` + `tk.Canvas` | High-DPI Deep Void-Graphite UI & real-time telemetry charts |
| **Asset & Config** | `Pillow`, `python-dotenv` | Programmatic multi-layer `.ico` generation & `.env` configuration |
| **Testing** | `pytest` | Offline loopback UDP integration & wire-format unit test suite |
| **Distribution** | `PyInstaller`, `Inno Setup 6` | Standalone `LocalDnsSinkhole.exe` & Windows installer |

### Run the Automated Test Suite
```powershell
.\.venv\Scripts\pytest.exe
```

---

## 📄 License

Distributed under the **MIT License**.
