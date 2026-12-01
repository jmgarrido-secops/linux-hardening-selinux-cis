# CIS RHEL 9 & ISO 27001:2022 Production Hardening Checklist

Operational pre-production sign-off checklist for Linux servers prior to onboarding into production.

---

## 1. Filesystem & Partition Isolation (CIS 1.1.x · ISO A.8.9)
- [ ] Separate partitions/mounts for `/tmp`, `/var`, `/var/log`, `/var/log/audit`, and `/home`.
- [ ] Mount `/tmp` and `/dev/shm` with `nodev,nosuid,noexec`.
- [ ] Disable unused filesystems (`cramfs`, `squashfs`, `udf`) via `/etc/modprobe.d/`.
- [ ] Enable AIDE (or EDR file integrity monitoring) and schedule daily baseline checks.

## 2. Bootloader, Kernel & MAC (CIS 1.4.x–1.6.x · ISO A.8.9 / A.8.20)
- [ ] Set GRUB2 password (`grub2-setpassword`) and verify `0600` permissions on `grub.cfg`.
- [ ] Apply `configs/sysctl/99-secops-hardening.conf` and verify with `sysctl --system`.
- [ ] Verify SELinux is `Enforcing` (`targeted` policy) with zero unexpected unconfined daemons.
- [ ] Disable core dumps (`* hard core 0` in `/etc/security/limits.d/99-secops.conf` and `fs.suid_dumpable = 0`).

## 3. Patching & Attack Surface Minimization (CIS 1.2.x, 2.x · ISO A.8.8)
- [ ] Minimal OS installation — remove compilers, legacy network tools (`telnet`, `rsh`, `ftp`), and unused daemons.
- [ ] Enable GPG signature verification (`gpgcheck=1`) on all package repositories.
- [ ] Configure automated security patch reporting or `dnf-automatic` / `unattended-upgrades` aligned with patch SLAs.

## 4. Network & Perimeter Controls (CIS 3.x–4.x · ISO A.8.20 / A.8.22)
- [ ] Enable host firewall (`firewalld` / `nftables`) with explicit default-deny inbound policy.
- [ ] Restrict administrative ports (SSH, Prometheus exporters, DBs) strictly to management VLANs / VPN / Bastion.
- [ ] Disable IPv6 if unused in the environment, or explicitly enforce IPv6 firewall parity.

## 5. Identity, SSH & Privilege Escalation (CIS 5.x · ISO A.8.2 / A.8.5)
- [ ] Deploy `configs/sshd/99-secops-hardening.conf` (key-only auth, `PermitRootLogin no`, modern KEX/Ciphers).
- [ ] Integrate centralized IAM (Entra ID / FreeIPA / LDAP / Okta) with MFA enforced at bastion/IdP.
- [ ] Configure `sudo` with `use_pty`, dedicated `logfile="/var/log/sudo.log"`, and least-privilege command aliases.
- [ ] Lock local root password or vault break-glass credentials with audited retrieval.

## 6. Logging, Auditd & EDR (CIS 6.x · ISO A.8.15 / A.8.16)
- [ ] Deploy `configs/auditd/99-secops-cis.rules` and confirm active rules via `auditctl -l`.
- [ ] Forward `rsyslog` / `journald` and `auditd` logs to central SIEM (ELK / Wazuh) over TLS.
- [ ] Verify EDR agent (SentinelOne / CrowdStrike Falcon) is installed, healthy, and communicating.
- [ ] Run `sudo bash scripts/cis-linux-audit.sh` and archive the JSON output as onboarding evidence.
