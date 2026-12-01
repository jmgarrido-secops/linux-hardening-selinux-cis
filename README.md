# Linux Hardening, SELinux & CIS Benchmark Baseline (RHCE)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CIS Benchmark](https://img.shields.io/badge/Aligned-CIS_Linux_L1%2FL2-0F172A)](#cis--iso-27001-control-mapping)
[![ISO 27001](https://img.shields.io/badge/Controls-ISO_27001%3A2022-16A34A)](#cis--iso-27001-control-mapping)

Production-oriented **Linux server hardening baseline**, **non-destructive CIS compliance audit script**, hardened drop-in configurations (`sshd`, `sysctl`, `auditd`), and an **SELinux operational triage runbook** designed for **RHEL 8/9 (Rocky/AlmaLinux)** and **Debian/Ubuntu** fleets.

Built from 15+ years of securing high-availability production Linux environments (`+200 servers`, `99.9% SLA`) and aligned with **RHCE** (`190-139-436`) and **ISO 27001:2022** technical controls.

---

## Defense-in-Depth Architecture

```mermaid
flowchart TB
    A["Perimeter & Host Firewall<br/>firewalld / nftables / iptables ACLs"] --> B["Access Control & SSH<br/>Key-only auth · No root login · Modern KEX/Ciphers"]
    B --> C["Mandatory Access Control<br/>SELinux Enforcing · Scoped Booleans & Policies"]
    C --> D["Kernel & Network Stack<br/>sysctl ASLR · rp_filter · No redirects · Hardened BPF"]
    D --> E["Audit & Tamper Detection<br/>auditd CIS Rules · File Permissions · SIEM Forwarding"]
```

---

## Repository Structure

```text
linux-hardening-selinux-cis/
├── README.md
├── LICENSE
├── .gitignore
├── scripts/
│   └── cis-linux-audit.sh                  # Read-only CIS & SELinux compliance auditor (text / JSON)
├── configs/
│   ├── sshd/
│   │   └── 99-secops-hardening.conf        # Drop-in hardened OpenSSH server configuration
│   ├── sysctl/
│   │   └── 99-secops-hardening.conf        # Kernel & TCP/IP stack hardening parameters
│   └── auditd/
│       └── 99-secops-cis.rules             # CIS-aligned auditd rules for identity, sudo, MAC & kernel
├── selinux/
│   ├── selinux-triage-runbook.md           # Practical SELinux troubleshooting without setenforce 0
│   └── secops_webapp_example.te            # Scoped least-privilege Type Enforcement module example
└── checklists/
    └── cis-rhel9-iso27001-checklist.md     # Operational checklist mapped to CIS L1/L2 & ISO 27001
```

---

## Quick Start

### 1. Run the Non-Destructive Compliance Audit

The audit script is **100% read-only** — it makes zero modifications to the host:

```bash
# Standard human-readable report (run with sudo for full sshd -T & auditd visibility)
sudo bash scripts/cis-linux-audit.sh

# Structured JSON summary for fleet reporting / Puppet / Ansible / SIEM ingestion
sudo bash scripts/cis-linux-audit.sh --json
```

### 2. Apply Hardened Drop-In Configs Safely

> **Operational Safety Notice:** Always test configuration changes in a staging VM first and keep an active secondary root/console session open before reloading `sshd` or firewall rules.

```bash
# Kernel & network hardening
sudo install -m 0644 configs/sysctl/99-secops-hardening.conf /etc/sysctl.d/99-secops-hardening.conf
sudo sysctl --system

# OpenSSH hardening (validate syntax BEFORE reloading!)
sudo install -m 0600 configs/sshd/99-secops-hardening.conf /etc/ssh/sshd_config.d/99-secops-hardening.conf
sudo sshd -t && sudo systemctl reload sshd

# Auditd rules (RHEL / Debian)
sudo install -m 0640 configs/auditd/99-secops-cis.rules /etc/audit/rules.d/99-secops-cis.rules
sudo augenrules --load
```

---

## CIS & ISO 27001 Control Mapping

| Security Domain | Artifact | CIS Linux Benchmark Ref | ISO 27001:2022 Annex A |
| :--- | :--- | :--- | :--- |
| Mandatory Access Control (SELinux) | [`selinux/selinux-triage-runbook.md`](selinux/selinux-triage-runbook.md) | 1.6.1.x (Enforcing, no unconfined services) | A.8.9, A.8.20 |
| Kernel & Network Stack | [`configs/sysctl/99-secops-hardening.conf`](configs/sysctl/99-secops-hardening.conf) | 1.5.x, 3.2.x, 3.3.x (ASLR, ptrace, ICMP, rp_filter) | A.8.9, A.8.20 |
| SSH Access Hardening | [`configs/sshd/99-secops-hardening.conf`](configs/sshd/99-secops-hardening.conf) | 5.1.x (Key-only, no root, timeouts, ciphers) | A.8.2, A.8.5, A.8.24 |
| System Auditing & Forensics | [`configs/auditd/99-secops-cis.rules`](configs/auditd/99-secops-cis.rules) | 6.2.3.x (Identity, sudoers, MAC, modules) | A.8.15, A.8.16 |
| Automated Compliance Audit | [`scripts/cis-linux-audit.sh`](scripts/cis-linux-audit.sh) | Cross-domain baseline verification | A.5.36, A.8.9 |

---

## Author

**Jose Manuel Garrido Mellado** — Senior SecOps & Infrastructure Security Engineer (`CISSP` · `RHCE` · `CKA`)  
Portfolio & Public CV: [jmgarrido-secops.pages.dev](https://jmgarrido-secops.pages.dev) · [LinkedIn](https://www.linkedin.com/in/josemanuelgarrido)
