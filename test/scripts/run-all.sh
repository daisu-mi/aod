#!/bin/sh
# Usage: run-all.sh outdir [nmap-scans] [tries-scans] [overhead-rounds] [connections]
# Runs every measurement, one after another, into subdirectories of outdir.
# Defaults: 1 Nmap run per target, 200 scans per condition for the first-try
# count, 5 overhead rounds, 40000 connections for the hook timing.
#   1 windows/      real Windows 11 (started here; its evaluation licence has
#                   expired and it shuts down about an hour after booting)
#   2 rhel/         real RHEL 9.9
#   3 fp-isn0/      FreeBSD guest, settings 0 6 7 8, emu_isn=0
#   4 fp-isn1/      the same, emu_isn=1
#   5 iss/          initial sequence numbers of all four, and the figure
#     ipid/         IP ID of three kinds of replies, six targets, and the figure
#   6 tries/        first-try count, settings 6 and 8, emu_isn 0 and 1
#   7 overhead/     throughput, connection rate, ping; IPv4 and IPv6
#   8 hooktime/     time per hook call (DTrace)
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
step "3 FreeBSD guest, emu_isn=0"; ./fingerprint.sh "$out/fp-isn0" $n "0 6 7 8" 0 >> "$log" 2>&1
step "4 FreeBSD guest, emu_isn=1"; ./fingerprint.sh "$out/fp-isn1" $n "0 6 7 8" 1 >> "$log" 2>&1
step "5 sequence numbers of the FreeBSD guest, module off and emu_isn=1"
prev=$($T 'sysctl -n net.inet.tcp.emu_kind')
$T 'sysctl -q net.inet.tcp.emu_kind=0 net.inet.tcp.emu_isn=0'
./iss-sample.sh "$out/iss" freebsd aodtap0 10.99.0.2 22 >> "$log" 2>&1
$T 'sysctl -q net.inet.tcp.emu_kind=8 net.inet.tcp.emu_isn=1'
./iss-sample.sh "$out/iss" shaped aodtap0 10.99.0.2 22 >> "$log" 2>&1
$T "sysctl -q net.inet.tcp.emu_isn=0 net.inet.tcp.emu_kind=$prev"
python3 iss-plot.py "$out/iss" >> "$log" 2>&1
step "5 IP ID of the FreeBSD guest: module off and settings 6, 7, 8"
for c in freebsd:0 setting6:6 setting7:7 setting8:8; do
  $T "sysctl -q net.inet.tcp.emu_isn=0 net.inet.tcp.emu_kind=${c#*:}"
  ./ipid-sample.sh "$out/ipid" ${c%:*} aodtap0 10.99.0.2 22 23 >> "$log" 2>&1
done
$T "sysctl -q net.inet.tcp.emu_kind=$prev"
python3 ipid-plot.py "$out/ipid" >> "$log" 2>&1
step "6 first-try count"; ./tries.sh "$out/tries" $nt >> "$log" 2>&1
step "7 overhead"; ./overhead.sh "$out/overhead" $rounds >> "$log" 2>&1
step "8 hook timing"; ./hooktime.sh "$out/hooktime" $conns >> "$log" 2>&1
step "comparison"
./compare.sh "$out" >> "$log" 2>&1
step "finished"; echo "results: $out (compare.txt, tries/summary.txt, overhead/summary.txt, iss/iss.pdf, ipid/ipid.pdf)"
