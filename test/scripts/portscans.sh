#!/bin/sh
# Usage: portscans.sh outdir [settings]
# For each setting of the FreeBSD guest (default "0 6 7 8"), runs Nmap's port
# scan types against port 22 (open) and 23 (closed), over IPv4 and IPv6.
# Each output starts with the command and the setting read before it.
cd "$(dirname "$0")"
out=${1:?usage: portscans.sh outdir [settings]}; kinds=${2:-"0 6 7 8"}; mkdir -p "$out"
T=./ssh-target.sh; dev=aodtap0; g4=10.99.0.2; g6=fe80::5054:ff:fea0:d002
prev=$($T 'sysctl -n net.inet.tcp.emu_kind') || exit 1
{ date -u; nmap --version | head -1; $T 'uname -r; sha256 /root/aod/aod.c /root/aod/aod.h /root/aod/aod.ko; kldstat | grep aod'
  echo "setting before the series: $prev"; } > "$out/environment.txt" 2>&1
for k in $kinds; do
  $T "sysctl -q net.inet.tcp.emu_kind=$k >/dev/null" || exit 1
  for t in sS sT sA sF sN sX sW sM; do
    { echo "# command: nmap -$t -n -Pn -p 22,23 --reason $g4"
      echo "# setting read before the scan: $($T 'sysctl -n net.inet.tcp.emu_kind')"
      sudo -n nmap -$t -n -Pn -p 22,23 --reason $g4; } > "$out/kind$k-$t-ipv4.txt" 2>&1
    { echo "# command: nmap -6 -$t -n -Pn -p 22,23 --reason $g6%$dev"
      echo "# setting read before the scan: $($T 'sysctl -n net.inet.tcp.emu_kind')"
      sudo -n nmap -6 -$t -n -Pn -p 22,23 --reason $g6%$dev; } > "$out/kind$k-$t-ipv6.txt" 2>&1
  done
done
$T "sysctl net.inet.tcp.emu_kind=$prev" >> "$out/environment.txt" 2>&1
{ for k in $kinds; do for v in 4 6; do echo "=== setting $k, IPv$v"
    for t in sS sT sA sF sN sX sW sM; do printf "%s  " -$t; grep '^2[23]/tcp' "$out/kind$k-$t-ipv$v.txt" | awk '{printf "%s %s (%s %s %s)   ", $1, $2, $4, $5, $6}'; echo; done
  done; done; } > "$out/summary.txt"
echo finished >> "$out/environment.txt"; cat "$out/summary.txt"
