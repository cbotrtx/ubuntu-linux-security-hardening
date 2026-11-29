# Ubuntu Linux Security Audit & Hardening

> **Project 1 of 5** in my Network Security Engineering lab. A real Ubuntu 26.04 desktop audited, hardened and verified across reboots, with every change backed up, justified and measured.

## Results at a glance

| Metric | Baseline | Final |
|---|---|---|
| Lynis hardening index | 61 | **66** |
| Lynis warnings | 0 | 0 |
| Lynis suggestions | 44 | **33** |
| NGINX exposure | all interfaces (`0.0.0.0:80`, `[::]:80`) | loopback only |
| UFW allow rules | 1 (SSH, unused) | 0 |
| Fail2ban | default SSH jail, no SSH server | 2 NGINX jails, bans via UFW |
| Audit trail | none | 9 auditd watch rules |
| Survives reboot | n/a | yes, verified twice |

## 1. Problem
A default Ubuntu desktop runs services and kernel settings tuned for convenience, not security. The goal was to reduce attack surface on a daily-use machine **without breaking** what it is used for (VMware/libvirt VMs, local development, printing, Tor and Ollama on loopback), and to prove every change with evidence.

## 2. Environment

| Component | Version / detail |
|---|---|
| OS | Ubuntu 26.04.1 LTS (desktop) |
| Web server | NGINX 1.28.3 (Apache2 installed but disabled) |
| Firewall | UFW (nftables backend) |
| Intrusion prevention | Fail2Ban 1.1.0 |
| Auditing | Lynis 3.1.6, auditd |
| Constraints | VMs need IP forwarding; Tor and Ollama stay on loopback |

## 3. Architecture

```text
          LAN / Internet
                |
        [ UFW: deny incoming ]  <-- Fail2ban inserts bans here
                |
   +------------+-------------+
   |   Ubuntu 26.04 host      |
   |                          |
   |  NGINX  127.0.0.1:80     |  loopback only
   |         [::1]:80         |
   |    |                     |
   |    +-> access.log -------+--> Fail2ban (nginx-bad-request)
   |    +-> error.log  -------+--> Fail2ban (nginx-botsearch)
   |                          |
   |  auditd -> watches /etc/{passwd,shadow,sudoers,nginx,ufw,...}
   |  sysctl -> kernel network and memory hardening
   +--------------------------+
```

## 4. Methodology
Every change followed the same loop:

1. **Baseline:** capture the current state as evidence.
2. **Back up** the config before touching it.
3. **Change** one thing.
4. **Verify** immediately.
5. **Reboot and re-verify** to catch configuration drift.
6. **Document** the reason, including for anything deliberately *not* changed.

## 5. Implementation

### 5.1 Restrict NGINX to loopback (D1-F01)
NGINX was listening on every interface. UFW blocked it, but if UFW were ever disabled the server would be on the LAN. Defence in depth means the service itself should only listen where needed.

```bash
sudo tar -czf ~/backups/nginx-etc.tar.gz -C /etc nginx
sudo sed -i -E 's/^(\s*)listen 80 default_server;/\1listen 127.0.0.1:80 default_server;/; s/^(\s*)listen \[::\]:80 default_server;/\1listen [::1]:80 default_server;/' /etc/nginx/sites-available/default
sudo nginx -t && sudo systemctl restart nginx
```
`restart` rather than `reload`: changing a wildcard bind to a specific address on the same port can fail on reload. Config: [`configs/nginx/default`](configs/nginx/default)

### 5.2 Fail2ban for NGINX
Ubuntu enables an `sshd` jail by default, but no SSH server runs here. It was replaced with jails that match the real attack surface. Settings live in `jail.local`, which survives package updates. Config: [`configs/fail2ban/jail.local`](configs/fail2ban/jail.local)

| Jail | Log | Detects |
|---|---|---|
| `nginx-botsearch` | error.log | scanners probing for admin panels |
| `nginx-bad-request` | access.log | malformed HTTP (400) from exploit tools |

Policy: 5 hits in 10 minutes = 1 hour ban, enforced through UFW.

### 5.3 Lynis baseline
`sudo lynis audit system --quick` gave **61/100, 0 warnings, 44 suggestions**. All 44 were triaged (section 8).

### 5.4 Quick wins
- **Legal banner** in `/etc/issue` and `/etc/issue.net`. [`configs/banner/`](configs/banner/)
- **Blocked kernel protocols** DCCP, SCTP, RDS and TIPC, which are rarely used and have a history of privilege-escalation bugs. [`configs/modprobe/`](configs/modprobe/)
- **Tooling:** `debsums` (file integrity, scheduled weekly), `apt-show-versions` (patch status), `needrestart` (stale libraries), `auditd` (audit trail).

### 5.5 Kernel hardening (sysctl)
Applied in `/etc/sysctl.d/99-day1-hardening.conf`. [`configs/sysctl/`](configs/sysctl/)

| Setting | Before | After | Purpose |
|---|---|---|---|
| `fs.protected_fifos` | 1 | 2 | stop FIFO hijacking in shared dirs |
| `fs.suid_dumpable` | 2 | 0 | no core dumps from privileged programs |
| `kernel.kptr_restrict` | 1 | 2 | hide kernel addresses from exploits |
| `net.core.bpf_jit_harden` | 0 | 2 | mitigate BPF JIT spraying |
| `net.ipv4.conf.{all,default}.log_martians` | 0 | 1 | log spoofed / impossible packets |
| `net.ipv4.conf.{all,default}.send_redirects` | 1 | 0 | host must not act as a router |

### 5.6 Audit trail (auditd)
Nine watch rules record writes and attribute changes to identity files, sudoers, and the NGINX, Fail2ban, UFW and sysctl configs. [`configs/audit/`](configs/audit/)

Detection test:
```bash
sudo touch /etc/nginx/nginx.conf
sudo ausearch -k nginx_config -i
```
Result: the log recorded the exact time, the login user (`auid=<USER>`), that it ran via sudo as root, and the binary used. That answers "who changed the web server config, and when?"

### 5.7 Configuration drift fixes (D1-F03)
The first post-reboot check showed two values had reverted:

| Value | Reverted by | Fix |
|---|---|---|
| `log_martians` back to 0 | UFW applies `/etc/ufw/sysctl.conf` at start, after `/etc/sysctl.d/` | set to 1 in UFW's file. [`configs/ufw/sysctl.conf`](configs/ufw/sysctl.conf) |
| `suid_dumpable` back to 2 | Apport crash reporter sets it when it starts | disabled Apport (`/etc/default/apport` and systemd) |

### 5.8 Firewall rule review (D1-F02)
An owner-added `22/tcp ALLOW IN Anywhere` rule (IPv4 and IPv6) was no longer needed, so it was removed under least privilege.

## 6. Findings

| ID | Finding | Severity | Status |
|---|---|---|---|
| D1-F01 | NGINX bound to all interfaces | Low (UFW mitigated) | Fixed, verified |
| D1-F02 | Unused SSH allow rule open to all sources | Low (no SSH server) | Removed, verified |
| D1-F03 | Kernel settings reverted at boot by UFW and Apport | Medium | Fixed, verified after reboot |

These are hardening concerns, not confirmed vulnerabilities. No compromise was identified.

## 7. Testing and verification
[`scripts/verify-hardening.sh`](scripts/verify-hardening.sh) is a read-only check of every control: NGINX binds, Apache state, UFW policy, Fail2ban jails, auditd rules, blocked protocols, sysctl values and a loopback HTTP test.

| Run | Evidence | Result |
|---|---|---|
| After first reboot | D1-07 | caught D1-F02 and D1-F03 |
| After fixes and second reboot | D1-08 | **all checks pass** |

## 8. Lynis triage

| Decision | IDs | Reason |
|---|---|---|
| Fixed | BANN-7126, BANN-7130, NETW-3200, PKGS-7370, PKGS-7394, DEB-0831, DEB-0880, ACCT-9628, ACCT-9630 | low risk, real value |
| Partly fixed | KRNL-6000 | 8 of 13 values applied (below) |
| Skipped: `ip_forward=0` | KRNL-6000 | VMware/libvirt NAT needs forwarding |
| Skipped: `modules_disabled=1` | KRNL-6000 | blocks VMware, GPU and USB drivers until reboot |
| Skipped: `rp_filter=1` | KRNL-6000 | loose mode (2) still drops unroutable spoofed packets; strict can drop VM/VPN traffic |
| Skipped: `unprivileged_bpf_disabled=1` | KRNL-6000 | current value 2 already blocks unprivileged BPF |
| Skipped: `sysrq=0` | KRNL-6000 | needs physical access; useful for desktop recovery |
| Skipped | USB-1000, PRNT-2307 | USB storage and printers are needed |
| Skipped | FILE-6310, BOOT-5122 | repartitioning is out of scope; GRUB password risks lockout |
| Skipped | AUTH-9282, AUTH-9286, AUTH-9328 | single-user desktop; strict umask breaks shared files |
| Deferred | HTTP-6710 | HTTPS is Project 2 |
| Deferred | HTTP-6640, HTTP-6643, PKGS-7346, ACCT-9622 | Apache package removal, package purge, process accounting |

## 9. Limitations
- Lynis 3.1.6 reports itself as over six months old and has no end-of-life entry for Ubuntu 26, so some checks may lag the OS.
- NGINX is loopback-only, so the Fail2ban jails have not yet blocked real traffic. Live ban testing is Project 5.
- No HTTPS yet (Project 2).
- Patch level and package vulnerabilities (CVE scanning) were not assessed.
- The hardening index measures configuration against a generic profile; it is not a risk score.

## 10. Rollback
Every change has a backup taken before it was made (kept outside this repo).

| Change | Rollback |
|---|---|
| NGINX bind | restore the `/etc/nginx` tarball, `nginx -t`, restart |
| Fail2ban | `sudo rm /etc/fail2ban/jail.local && sudo systemctl restart fail2ban` |
| sysctl | `sudo rm /etc/sysctl.d/99-day1-hardening.conf` and reapply saved values |
| Protocols | `sudo rm /etc/modprobe.d/disable-uncommon-net-protocols.conf` |
| auditd rules | `sudo rm /etc/audit/rules.d/50-day1-hardening.rules && sudo augenrules --load` |
| Apport | restore `/etc/default/apport`, `sudo systemctl enable --now apport` |

## 11. Evidence index

| ID | File | Shows |
|---|---|---|
| D1-01 | `evidence/logs/D1-01-baseline-nginx-listen.txt` | NGINX on all interfaces |
| D1-02 | `evidence/logs/D1-02-after-nginx-listen.txt` | NGINX on loopback only |
| D1-03 | `evidence/test-results/D1-03-lynis-baseline.txt` | Lynis 61 |
| D1-04 | `evidence/logs/D1-04-fail2ban-status.txt` | 2 NGINX jails |
| D1-05 | `evidence/test-results/D1-05-lynis-after.txt` | Lynis 64 |
| D1-06 | `evidence/test-results/D1-06-lynis-final.txt` | Lynis 66 |
| D1-07 | `evidence/logs/D1-07-post-reboot-verification.txt` | drift and SSH rule found |
| D1-08 | `evidence/logs/D1-08-final-reboot-verification.txt` | all checks pass |

Evidence is redacted: hostname, username, private IPs, MAC and link-local addresses are replaced with placeholders. Raw Lynis `.dat` reports are excluded.

## 12. Lessons learned
- A setting in `/etc/sysctl.d/` is not the final word. Services that start later can overwrite it, and only a post-reboot check reveals it.
- Generic hardening guides would have broken this machine (forwarding, module locking). Context beats checklists.
- Every firewall rule needs an owner and a reason.
- Documenting what you *didn't* change, and why, matters as much as what you did.

## License
MIT, see [LICENSE](LICENSE).

## Update (2026-11-17)

Project 2 (nginx-secure-reverse-proxy-lab) replaced the NGINX default site with a default-deny catch-all. A request to the bare loopback IP is now dropped (status 444), so `scripts/verify-hardening.sh` prints `000` for the loopback HTTP check instead of `200`. This is the expected, more secure result. NGINX is still active, enabled and bound to loopback only.

## Update (2026-11-29): Fail2ban now bans with nftables

On Day 5 (intrusion-detection-auto-blocking, finding D5-F01) I tested these jails from the attacker's side. A ban made through UFW never blocked traffic arriving on the loopback interface: UFW's before.rules accept everything on `lo` before the user rules where Fail2ban inserts its REJECT. Fail2ban and UFW both listed the ban, yet the "attacker" (127.0.0.2) still got HTTP 200.

`banaction` and `banaction_allports` in `configs/fail2ban/jail.local` are now `nftables`. Fail2ban's nftables action uses its own chain at input priority -1, which runs before UFW, so bans block on every interface. Verified: banned address 000, operator 200, also after reboot. UFW remains the host firewall; only Fail2ban's enforcement moved.
