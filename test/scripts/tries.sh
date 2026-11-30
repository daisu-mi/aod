#!/bin/sh
# Usage: tries.sh outdir [scans] [settings]
# How often does one run of Nmap's OS detection settle on its first try?
# Nmap measures again, up to five times, until a try matches a database entry
# perfectly. For each setting (default "6 8") the FreeBSD guest is scanned
# `scans` times (default 200). Every output is kept; summary.txt counts the
# tries and the verdicts.
cd "$(dirname "$0")"
out=${1:?usage: tries.sh outdir [scans] [settings]}; n=${2:-200}; kinds=${3:-"6 8"}; mkdir -p "$out"
T=./ssh-target.sh; g4=10.99.0.2
prev=$($T 'sysctl -n net.inet.tcp.emu_kind') || exit 1
{ echo "== date"; date -u; nmap --version | head -1; sha256sum /usr/share/nmap/nmap-os-db
  echo "== guest"; $T 'uname -r; sha256 /root/aod/aod.c /root/aod/aod.h /root/aod/aod.ko; kldstat | grep aod'
  echo "== scans per setting: $n; settings: $kinds; setting before the series: $prev"; } > "$out/environment.txt" 2>&1
for k in $kinds; do
  $T "sysctl -q net.inet.tcp.emu_kind=$k >/dev/null" || exit 1
  s=$($T 'echo "emu_kind $(sysctl -n net.inet.tcp.emu_kind)"')
  i=1; while [ $i -le $n ]; do
    { echo "# command: nmap -O -d -n -Pn -p 22,23 --osscan-guess $g4"
      echo "# setting read at the start of this series: $s"
      sudo -n nmap -O -d -n -Pn -p 22,23 --osscan-guess $g4; } > "$out/kind$k-run$i.txt" 2>&1
    i=$((i+1)); done
done
$T "sysctl net.inet.tcp.emu_kind=$prev" >> "$out/environment.txt" 2>&1
{ for k in $kinds; do
    python3 analyze-nmap.py "setting $k=$out/kind$k-run*.txt" | sed -n '1,/fixed tests/p;/SEQ, numeric/,$p' | grep -v 'fixed tests'
  done; } > "$out/summary.txt"
echo finished >> "$out/environment.txt"; cat "$out/summary.txt"
