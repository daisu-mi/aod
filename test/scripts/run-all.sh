#!/bin/sh
# Usage: run-all.sh outdir [nmap-scans] [tries-scans] [overhead-rounds] [connections]
# Runs every measurement, one after another, into subdirectories of outdir.
# Defaults: 1 Nmap run per target, 200 scans per condition for the first-try
# count, 5 overhead rounds, 40000 connections for the hook timing.
#   1 windows/      real Windows 11 (started here; its evaluation licence has
#                   expired and it shuts down about an hour after booting)
#   2 rhel/         real RHEL 9.9
#   3 fp/           FreeBSD guest, settings 0 6 7 8
#   4 iss/, ipid/   initial sequence numbers (one source port) and IP ID of
#                   personalities 7 and 8; figures/ holds the four figures
#   5 tries/        first-try count, settings 6 and 8
#   6 overhead/     throughput, connection rate, ping; IPv4 and IPv6
#   7 hooktime/     time per hook call (DTrace)
#   compare.txt     each personality against its real host, field by field
# The RHEL guest and the FreeBSD guest must be running (run-rhel.sh,
# run-target.sh). Nothing outside the closed test links is contacted.
cd "$(dirname "$0")"
out=${1:?usage: run-all.sh outdir [nmap-scans] [tries-scans] [overhead-rounds] [connections]}
n=${2:-1}; nt=${3:-200}; rounds=${4:-5}; conns=${5:-40000}
mkdir -p "$out"; log="$out/run-all.log"
step() { echo "=== $(date '+%F %T') $*" | tee -a "$log"; }
T=./ssh-target.sh
$T true || { echo "the FreeBSD guest does not answer" >&2; exit 1; }
./ssh-rhel.sh true || { echo "the RHEL guest does not answer" >&2; exit 1; }

step "1 Windows 11: starting the guest"
if ! ping -c1 -W2 10.99.0.10 >/dev/null 2>&1; then ./run-win.sh; sleep 120; fi
ping -c1 -W2 10.99.0.10 >/dev/null 2>&1 || { echo "the Windows guest does not answer" >&2; exit 1; }
step "1 Windows 11: fingerprint"; ./reference-windows.sh "$out/windows" $n >> "$log" 2>&1
step "1 Windows 11: sequence numbers"; ./iss-sample.sh "$out/iss" windows aodtap2 10.99.0.10 135 >> "$log" 2>&1
step "1 Windows 11: IP ID"; ./ipid-sample.sh "$out/ipid" windows aodtap2 10.99.0.10 135 23 >> "$log" 2>&1
step "2 RHEL 9: fingerprint"; ./reference-rhel.sh "$out/rhel" $n >> "$log" 2>&1
step "2 RHEL 9: sequence numbers"; ./iss-sample.sh "$out/iss" rhel aodtap4 10.99.0.30 22 >> "$log" 2>&1
step "2 RHEL 9: IP ID"; ./ipid-sample.sh "$out/ipid" rhel aodtap4 10.99.0.30 22 23 >> "$log" 2>&1
step "3 FreeBSD guest, settings 0 6 7 8"; ./fingerprint.sh "$out/fp" $n "0 6 7 8" >> "$log" 2>&1
step "4 sequence numbers and IP ID of the FreeBSD guest under personalities 7 and 8"
prev=$($T 'sysctl -n net.inet.tcp.emu_kind')
for k in 7 8; do
  $T "sysctl -q net.inet.tcp.emu_kind=$k"
  ./iss-sample.sh "$out/iss" setting$k aodtap0 10.99.0.2 22 >> "$log" 2>&1
  ./ipid-sample.sh "$out/ipid" setting$k aodtap0 10.99.0.2 22 23 >> "$log" 2>&1
done
$T "sysctl -q net.inet.tcp.emu_kind=$prev"
./figures.sh "$out" >> "$log" 2>&1
step "5 first-try count"; ./tries.sh "$out/tries" $nt >> "$log" 2>&1
step "6 overhead"; ./overhead.sh "$out/overhead" $rounds >> "$log" 2>&1
step "7 hook timing"; ./hooktime.sh "$out/hooktime" $conns >> "$log" 2>&1
step "comparison"
./compare.sh "$out" >> "$log" 2>&1
step "finished"; echo "results: $out (compare.txt, tries/summary.txt, overhead/summary.txt, figures/)"
