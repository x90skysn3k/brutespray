# Brutespray

![Version](https://img.shields.io/badge/Version-2.7.10-red) [![goreleaser](https://github.com/x90skysn3k/brutespray/actions/workflows/release.yml/badge.svg)](https://github.com/x90skysn3k/brutespray/actions/workflows/release.yml) [![Go Report Card](https://goreportcard.com/badge/github.com/x90skysn3k/brutespray/v2)](https://goreportcard.com/report/github.com/x90skysn3k/brutespray/v2) [![GitHub stars](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fapi.github.com%2Frepos%2Fx90skysn3k%2Fbrutespray&query=%24.stargazers_count&label=Stars&logo=github)](https://github.com/x90skysn3k/brutespray/stargazers)

Created by: Shane Young/@x90sky && Jacob Robles/@shellfail

Inspired by: Leon Johnson/@sho-luv

## Description

Brutespray automatically attempts default credentials on discovered services. It takes scan output from Nmap (GNMAP/XML), Nessus, Nexpose, JSON, and lists, then brute-forces credentials across 40+ protocols in parallel. Built in Go with an interactive terminal UI, embedded wordlists, and resume capability.

<img src="https://i.imgur.com/6fQI6Qs.png" width="500">

## Quick Install

```bash
go install github.com/x90skysn3k/brutespray/v2@latest
```

[Release Binaries](https://github.com/x90skysn3k/brutespray/releases) | [Build from Source](docs/installation.md) | [Docker](docs/installation.md#docker)

## Quick Start

```bash
# From Nmap scan output
brutespray -f nmap.gnmap -u admin -p password

# Target a specific host
brutespray -H ssh://192.168.1.1:22 -u admin -p passlist.txt

# CIDR range
brutespray -H ssh://10.1.1.0/24:22 -u root -p passlist.txt

# Combo credentials
brutespray -H ssh://10.0.0.1:22 -C root:root
```

See [all examples](docs/examples.md) for more usage patterns.

## Demo

<img src="brutespray.gif" width="512">

## Features

- **40+ protocols** — SSH, FTP, RDP, SMB, MySQL, PostgreSQL, Redis, LDAP, WinRM, and [more](docs/services.md)
- **Module parameters** — Per-module settings via `-m KEY:VALUE` (auth type, target path, NTLM domain, etc.)
- **Multi-auth support** — HTTP Basic/Digest/NTLM auto/forced modes, SMTP PLAIN/LOGIN, IMAP/POP3 SASL, SMB pass-the-hash
- **Interactive TUI** — Tabbed views including Findings, live settings, pause/resume hosts ([details](docs/tui.md))
- **Multiple input formats** — Nmap GNMAP/XML, Nessus, Nexpose, JSON, lists ([details](docs/usage.md))
- **Password spray mode** — Lockout-aware spraying with configurable delays ([details](docs/advanced.md#password-spray-mode))
- **SOCKS5 proxy** — Full proxy support with authentication ([details](docs/advanced.md#socks5-proxy))
- **Resume & checkpoint** — Interrupt with Ctrl+C, resume later ([details](docs/advanced.md#resume-and-checkpoints))
- **Embedded wordlists** — Layered manifest system compiled into the binary ([details](docs/wordlists.md))
- **Summary reports** — JSON, CSV, Metasploit RC, NetExec scripts ([details](docs/output.md))
- **Performance tuning** — Dynamic threading, circuit breaker, rate limiting ([details](docs/advanced.md#performance-tuning))
- **YAML config files** — Per-engagement settings ([details](docs/usage.md#yaml-config-file))

## How Brutespray Compares

| Feature | brutespray | hydra | medusa | ncrack | brutus |
|---|---|---|---|---|---|
| Single static binary | ✅ | ❌ | ❌ | ❌ | ✅ |
| Interactive TUI | ✅ | ❌ | ❌ | ❌ | ❌ |
| Checkpoint / resume | ✅ | ❌ | ❌ | ✅ | ❌ |
| Spray mode (lockout-aware) | ✅ | ❌ | ❌ | ❌ | ❌ |
| Per-attempt JSONL output | ✅ | ⚠️ | ❌ | ❌ | ❌ (success-only) |
| SOCKS5 + proxy rotation | ✅ | ⚠️ | ❌ | ❌ | ❌ |
| Embedded SSH bad-keys (CVE-tagged) | ✅ | ❌ | ❌ | ❌ | ✅ |
| Pipeline stdin (naabu / fingerprintx / masscan) | ✅ | ❌ | ❌ | ❌ | ✅ |
| Pre-auth RDP recon (NLA / sticky-keys) | ✅ | ❌ | ❌ | ❌ | ✅ |
| Nmap/Masscan gnmap + XML / Nessus / Nexpose import | ✅ | ⚠️ | ❌ | ❌ | ⚠️ (nmap only) |
| Per-module params (`-m KEY:VAL`) | ✅ | ❌ | ❌ | ❌ | partial |
| Service count | 41 | 50+ | 34 | 14 | 23 |

> Symbols reflect documented behavior at PR time. Competing tools change quickly.

## Supported Services

`ssh` `ftp` `ftps` `telnet` `smtp` `smtp-vrfy` `imap` `pop3` `mysql` `postgres` `mssql` `mongodb` `redis` `vnc` `snmp` `smbnt` `rdp` `http` `https` `vmauthd` `teamspeak` `asterisk` `nntp` `oracle` `xmpp` `ldap` `ldaps` `winrm` `rexec` `rlogin` `rsh` `wrapper`

Full details and service-specific notes: [docs/services.md](docs/services.md)

Print discovered services from a scan file with `-P -q`:

<img src="https://i.imgur.com/97ENS23.png" width="500">

## Documentation

| Guide | Description |
|-------|-------------|
| [Installation](docs/installation.md) | Go install, release binaries, build from source, Docker |
| [Usage](docs/usage.md) | CLI flags, config files, input formats |
| [Services](docs/services.md) | All 40+ protocols with ports, status, and notes |
| [Examples](docs/examples.md) | Common usage patterns and recipes |
| [Interactive TUI](docs/tui.md) | Keybindings, tabs, Findings, live settings |
| [Advanced](docs/advanced.md) | Spray mode, proxy, resume, performance tuning |
| [Wordlists](docs/wordlists.md) | Manifest system, layers, overrides, customization |
| [Output & Reporting](docs/output.md) | Summary reports, Metasploit/NetExec integration |

## Star History

<!-- star-history:start -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/x90skysn3k/brutespray/star-history/assets/star-history/star-history-dark.svg">
  <img alt="Star history" src="https://raw.githubusercontent.com/x90skysn3k/brutespray/star-history/assets/star-history/star-history-light.svg">
</picture>
<!-- star-history:end -->
