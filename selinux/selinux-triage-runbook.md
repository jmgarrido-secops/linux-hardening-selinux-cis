# SELinux Operational Triage Runbook (RHCE Standard)

> **Golden Rule:** Never "fix" a production service with `setenforce 0`. Diagnose the exact AVC denial, verify whether the action is legitimate, and apply the narrowest fix (label → port → boolean → scoped module).

---

## 1. Quick Health & Status Check

```bash
# Verify SELinux status, active policy, and mode
sestatus
getenforce

# Identify unconfined processes that may warrant confinement review
ps -eZ | grep unconfined_service_t
```

---

## 2. Diagnose AVC Denials (Root-Cause First)

```bash
# Inspect recent Access Vector Cache (AVC) denials from auditd
sudo ausearch -m AVC,USER_AVC -ts recent

# Human-readable remediation hints (requires setroubleshoot-server)
sudo sealert -a /var/log/audit/audit.log

# Check if a denial is hidden by a dontaudit rule (temporary troubleshooting only)
sudo semodule -DB   # disable dontaudit
# ... reproduce issue ...
sudo semodule -B    # re-enable dontaudit immediately after!
```

---

## 3. Resolution Hierarchy (Strictest to Broadest)

Always work top-down and stop at the first level that solves the legitimate requirement:

### Level 1 — File Context Mislabeling (Most Common, ~70% of cases)

Files copied with `mv` or extracted from tarballs often carry the wrong label (e.g., `user_home_t` inside `/srv/webapp`).

```bash
# Inspect current labels
ls -laZ /srv/webapp

# Register persistent file context rule and relabel
sudo semanage fcontext -a -t httpd_sys_content_t "/srv/webapp(/.*)?"
sudo restorecon -Rv /srv/webapp
```

### Level 2 — Non-Standard Port Binding

When a confined daemon (e.g., Nginx, HAProxy, SSH) listens on a custom port:

```bash
# List existing port labels
sudo semanage port -l | grep http_port_t

# Allow web server to bind to custom TCP port 8443
sudo semanage port -a -t http_port_t -p tcp 8443
```

### Level 3 — Built-In SELinux Booleans

Use persistent (`-P`) booleans only when required by architecture (e.g., Nginx reverse-proxying to an upstream socket/port):

```bash
# Inspect relevant booleans and their descriptions
sudo semanage boolean -l | grep httpd

# Enable reverse proxy outbound network connections persistently
sudo setsebool -P httpd_can_network_connect on
```

### Level 4 — Scoped Custom Type Enforcement Module (Last Resort)

Avoid blindly running `audit2allow -M` on the entire audit log. Filter by specific service/time, **review every generated `.te` line**, and compile manually:

```bash
# Generate readable .te source from a narrow time window & subject context
sudo ausearch -m AVC -ts today -sc connect | audit2allow -m secops_webapp > secops_webapp.te

# Review secops_webapp.te carefully (see selinux/secops_webapp_example.te)
# Compile, package, and install:
checkmodule -M -m -o secops_webapp.mod secops_webapp.te
semodule_package -o secops_webapp.pp -m secops_webapp.mod
sudo semodule -i secops_webapp.pp

# Verify installed custom modules
sudo semodule -lfull | grep secops
```

---

## 4. Safe Per-Domain Permissive Debugging

If you must debug a brand-new daemon without lowering global host protection (`Enforcing` stays intact for the entire OS):

```bash
# Set ONLY one domain permissive temporarily
sudo semanage permissive -a httpd_t

# Revert immediately after collecting denials
sudo semanage permissive -d httpd_t
```
