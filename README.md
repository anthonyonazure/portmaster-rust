# Portmaster (Rust Core & Unlocked Edition)

[![License](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)

An advanced, privacy-first application firewall and traffic controller for Linux and Windows.

This fork modernizes Portmaster by introducing a high-performance **Rust Core** (`pm-core`), unlocking all features locally with zero external account dependencies, and integrating the **Xray proxy engine** for application-level split tunneling and circumvention.

---

## Key Features & Highlights

- **Pure Rust Core (`portmaster-core-rs`)**:
  Rewritten from the ground up in Rust (`crates/pm-*`) for minimal memory footprint, blazing speed, and memory safety. Both the new Rust core and the legacy Go core are supported.
- **Integrated Xray Proxy Engine (`pm-xray` & `pm-splittun`)**:
  Route individual applications, domains, or traffic scopes through your own VLESS (Reality/Vision), Shadowsocks, Trojan, or SOCKS5 proxies without needing external TUN adapters.
- **100% Unlocked & Local**:
  No Safing account, sign-in, or subscription required. Network history recording, per-app bandwidth accounting, and advanced filter rules operate completely offline.
- **Cross-Platform Interception**:
  - **Linux**: Intercepts packets via `NFQUEUE` with `iptables` rules and kernel process resolution via `/proc`.
  - **Windows**: Deep packet inspection and connection verdict handling via the Windows Filtering Platform (WFP) kernel driver (`PortmasterKext.sys`) and IP Helper API.
- **Encrypted DNS**:
  Built-in DNS proxy supporting DNS-over-TLS (DoT) and DNS-over-HTTPS (DoH) with split-horizon routing and blocklist enforcement.
- **Modern UI Options**:
  - **Qt 6 Native UI (`portmaster-qt`)**: Native C++/QML desktop application with Dashboard, live network monitor, per-app controls, and full V2Ray/Xray node editor.
  - Full-featured Angular desktop UI with unlocked settings and proxy routing controls.
  - Experimental ultra-lightweight Leptos/WASM web dashboard (`pilot/leptos/web`).

---

## Qt 6 Native Interface

| Dashboard & Activity Timeline | Xray Routing & Node Editor |
|---|---|
| ![Qt Dashboard](assets/screenshots/qt-dashboard.png) | ![Qt Xray Node Editor](assets/screenshots/qt-node-editor.png) |

---

## Status of this fork: build from source, no installer

> **Security notice.** This repository is a fork of
> [VLOD-ZDOV/portmaster-rust](https://github.com/VLOD-ZDOV/portmaster-rust),
> which is itself a fork of [safing/portmaster](https://github.com/safing/portmaster).
> It publishes **no releases and no installer**. The upstream fork's
> `curl ... | sudo bash` and `irm ... | iex` one-liners were removed on purpose:
> they download unsigned, unverified binaries from a third party's GitHub
> releases and install them as root / SYSTEM.
>
> The scripts in `scripts/patch-portmaster.*` remain for reference, now have no
> default download source, and still do not verify what they download. Do not
> run them against a machine you care about.
>
> Build from source (below) and review the code before running it anywhere.

---

## Architecture Overview

```
                      ┌──────────────────────────────────────┐
                      │          Portmaster UI               │
                      │  (Angular / Tauri / Leptos Pilot)    │
                      └──────────────────┬───────────────────┘
                                         │ REST / WebSocket API
                                         ▼
                      ┌──────────────────────────────────────┐
                      │    Portmaster Core (Rust / Go)       │
                      │ ┌──────────────┐    ┌──────────────┐ │
                      │ │  pm-firewall │    │  pm-resolver │ │
                      │ └──────┬───────┘    └──────────────┘ │
                      │        │                             │
                      │ ┌──────▼───────┐    ┌──────────────┐ │
                      │ │ pm-splittun  │───►│   pm-xray    │ │
                      │ └──────────────┘    └──────┬───────┘ │
                      └─────────┬──────────────────┼─────────┘
                                │                  │
         ┌──────────────────────┴────────┐         │ Upstream Proxy
         ▼                               ▼         ▼ (VLESS / SS / Trojan)
 ┌──────────────┐                 ┌──────────────┐
 │ Linux Filter │                 │ Windows WFP  │
 │ (NFQUEUE)    │                 │ (KEXT Driver)│
 └──────────────┘                 └──────────────┘
```

### Workspace Crates

| Crate | Description |
|---|---|
| `pm-core` | Application entry point, service manager, and lifecycle orchestration |
| `pm-firewall` | Connection tracking, verdict pipeline, and rule evaluation engine |
| `pm-splittun` | Split tunneling controller directing traffic between local filter and proxy |
| `pm-xray` | Embedded Xray proxy client runtime and configuration manager |
| `pm-resolver` | Secure DNS engine supporting DoH, DoT, blocklists, and caching |
| `pm-winkext` | Windows Filtering Platform (WFP) kernel extension driver interface |
| `pm-network` | Process detection, connection state table, and socket mapper |
| `pm-database` | Local SQLite database storage for connections, history, and metrics |

---

## Building from Source

### Prerequisites

- **Rust**: 1.80+ (`rustup default stable`)
- **Go**: 1.22+ (if building the legacy Go core)
- **Node.js**: 18+ & `npm` (for the Angular desktop UI)

### Build Rust Core

```bash
# Build native release binary
cargo build --release -p pm-core --bin portmaster-core-rs

# Result binary:
# Linux:   target/release/portmaster-core-rs
# Windows: target/release/portmaster-core-rs.exe
```

### Build UI Bundle

```bash
cd desktop/angular
npm ci --legacy-peer-deps
npm run build-libs
npx ng build --configuration production --base-href /ui/modules/portmaster/ portmaster

# Pack bundle
cd dist && zip -r ../../../portmaster.zip .
```

---

## Switching Between Cores on Linux

The system service can be toggled at any time using the bundled switcher:

```bash
# Check active core
sudo ./packaging/linux/portmaster-core-switch.sh status

# Switch to Rust core
sudo ./packaging/linux/portmaster-core-switch.sh rust

# Switch to Go core
sudo ./packaging/linux/portmaster-core-switch.sh go
```

---

## License

This project is licensed under the [GPL-3.0 License](LICENSE).
Portions derived from the upstream project are Copyright (c) Safing ICS Technologies GmbH.
All modifications and Rust core implementation are released under the same open-source terms.
