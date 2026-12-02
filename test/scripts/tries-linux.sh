#!/bin/sh
# Usage: tries-linux.sh outdir [scans] [settings]
# How often does one run of Nmap's OS detection settle on its first try?
# Nmap measures again, up to five times, until a try matches a database entry
# perfectly. For each setting (default "6 8") the Linux guest linux2 (10.99.0.22, module of ../linux) is scanned
# `scans` times (default 200). Every output is kept, with the command and the
# setting read on the guest just before that scan; summary.txt counts the
# tries and the verdicts.
cd "$(dirname "$0")"
out=${1:?usage: tries-linux.sh outdir [scans] [settings]}; n=${2:-200}; kinds=${3:-"6 8"}; mkdir -p "$out"
T=./ssh-linux2.sh; g4=10.99.0.22; D=${AOD_LINUX_DIR:-aod-parity/linux}
prev=$($T 'sysctl -n net.ipv4.tcp_emu_kind') || exit 1
{ echo "== date"; date -u; nmap --version | head -1
  echo "== guest"; $T "uname -r; lsmod | grep aod; echo loaded srcversion \$(sudo cat /sys/module/aod_linux/srcversion), file srcversion \$(modinfo -F srcversion ./aod_linux.ko)"
  echo "== scans per setting: $n; settings: $kinds; setting before the series: $prev"; } > "$out/environment.txt" 2>&1
for k in $kinds; do
  $T "sudo sysctl -qw net.ipv4.tcp_emu_kind=$k >/dev/null" || exit 1
  i=1; while [ $i -le $n ]; do
    { echo "# command: nmap -O -d -n -Pn -p 22,23 --osscan-guess $g4"
      echo "# setting read before the scan: $($T 'echo "emu_kind $(sysctl -n net.ipv4.tcp_emu_kind)"')"
      sudo -n nmap -O -d -n -Pn -p 22,23 --osscan-guess $g4; } > "$out/kind$k-run$i.txt" 2>&1
    i=$((i+1)); done
done
$T "sudo sysctl -w net.ipv4.tcp_emu_kind=$prev" >> "$out/environment.txt" 2>&1
{ for k in $kinds; do
    python3 analyze-nmap.py "setting $k=$out/kind$k-run*.txt" | sed -n '1,/fixed tests/p;/SEQ, numeric/,$p' | grep -v 'fixed tests'
  done; } > "$out/summary.txt"
echo finished >> "$out/environment.txt"; cat "$out/summary.txt"
