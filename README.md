# SigmaOS-nmap

SigmaOS network scanning and discovery tool inspired by nmap.

## Overview

Provides port scanning, host discovery, and service detection capabilities for network reconnaissance and security auditing.

## Features

- TCP connect port scanning
- Ping-based host discovery
- Configurable port ranges
- Service detection for common ports
- Async/parallel scanning
- Range scanning for multiple hosts

## Usage

```bash
sigmaos-nmap scan <ip>              # Scan a single host
sigmaos-nmap scan-range <start> <end>  # Scan an IP range
sigmaos-nmap status                 # Show scanner status
```

## Examples

```bash
sigmaos-nmap scan 192.168.1.1
sigmaos-nmap scan-range 192.168.1.1 192.168.1.10
```

## Build & Test

```sh
cargo build
cargo test
```

## What's next

- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS-pf-firewall](https://github.com/AaryanSinghChauhan09/SigmaOS-pf-firewall) — Firewall management
- [SigmaOS-fail2ban](https://github.com/AaryanSinghChauhan09/SigmaOS-fail2ban) — Intrusion prevention
- [SigmaOS-security-hardening](https://github.com/AaryanSinghChauhan09/SigmaOS-security-hardening) — Security hardening
