#!/usr/bin/env bash
# verify-hardening.sh - Day 1 read-only verification. Run with sudo.
set -u
echo "== Boot time: $(uptime -s)"
echo "== NGINX";    systemctl is-active nginx; systemctl is-enabled nginx; ss -tln | grep -E ':80 '
echo "== Apache2";  systemctl is-active apache2; systemctl is-enabled apache2
echo "== UFW";      ufw status verbose
echo "== Fail2ban"; fail2ban-client status
echo "== auditd";   systemctl is-active auditd; echo "rules loaded: $(auditctl -l | wc -l)"
echo "== Blocked protocols"; lsmod | grep -E '^(dccp|sctp|rds|tipc)' || echo "none loaded"
echo "== sysctl";   sysctl fs.protected_fifos fs.suid_dumpable kernel.kptr_restrict net.core.bpf_jit_harden net.ipv4.conf.all.log_martians net.ipv4.conf.all.send_redirects net.ipv4.ip_forward
echo "== HTTP on bare 127.0.0.1 (200 = Project 1 default site, 000 = dropped by Project 2 catch-all)"; curl -s -o /dev/null -w '%{http_code}\n' 127.0.0.1
