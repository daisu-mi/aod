#!/bin/sh
# Usage: run-all-linux.sh outdir [nmap-scans] [tries-scans] [overhead-rounds] [connections] [reference]
# The measurement of the Linux module (../linux/aod_linux.c) on the guest
# linux2 (10.99.0.22 and fe80::5054:ff:fea0:d022 on aodtap3), one step after
# another, into subdirectories of outdir. Modelled on run-all.sh.
# Defaults, as run-all.sh: 1 Nmap run per setting and protocol, 200 scans per
# setting for the first-try count, 5 overhead rounds, 40000 connections for
# the hook timing; real-host records from test/out/official-20261201b (read
# only; the real hosts are not contacted here).
#   0 environment.txt  kernel of the guest, checksums of the source here and
#                   of the source and module on the guest, the build, tools
#   1 fp/           the guest under settings 0 6 7 8: Nmap over IPv4 and
#                   IPv6, p0f, JA4T (fingerprint-linux.sh)
#   2 iss/, ipid/   initial sequence numbers and IP ID under settings 7 and
#                   8 (iss-sample.sh, ipid-sample.sh); each series has a .txt
#                   with the commands and the setting read before and after
#   3 figures/      the four figures, each personality against the series
#                   of the real host in the reference (figures-linux.sh)
#   4 tries/        first-try count, settings 6 and 8 (tries-linux.sh)
#   5 netns/        namespace c1 unset and set to 8, and the host meanwhile
#                   (rescan-netns-linux.sh)
#   6 overhead/     throughput, connection rate, ping; IPv4 and IPv6
#                   (overhead-linux.sh)
#   7 hooktime/     time per hook call (hooktime-linux.sh, bpftrace)
#   compare.txt     each personality against its real host (compare-linux.sh)
#   8 tests/        functional tests (linux-parity-tests.sh); loads the
#                   module anew. Last, because one of the tests loads the
#                   connection-tracking modules (nf_conntrack, nf_defrag_*),
#                   which stay loaded until the guest is rebooted.
# The overhead and the hook timing must not be measured with those modules
# loaded: environment.txt records the full lsmod of the guest at the start
# and again just before stage 6, and stage 6 is refused when nf_conntrack is
# loaded (reboot the guest and run again).
# The guest linux2 must be running (run-linux2.sh). Only its two test
# addresses and its link-local addresses on aodtap3 are contacted.
cd "$(dirname "$0")"
out=${1:?usage: run-all-linux.sh outdir [nmap-scans] [tries-scans] [overhead-rounds] [connections] [reference]}
n=${2:-1}; nt=${3:-200}; rounds=${4:-5}; conns=${5:-40000}; ref=${6:-test/out/official-20261201b}
mkdir -p "$out"; log="$out/run-all.log"
step() { echo "=== $(date '+%F %T') $*" | tee -a "$log"; }
T=./ssh-linux2.sh; dev=aodtap3; g4=10.99.0.22
# Checked at the start as well, so that the run does not stop after stage 5.
if $T 'lsmod | grep -q "^nf_conntrack "'; then
  echo "refused: nf_conntrack is loaded on the guest. Reboot the guest (./ssh-linux2.sh sudo reboot) and run this script again with a new outdir." >&2
  exit 1
fi
$T true || { echo "the guest linux2 does not answer" >&2; exit 1; }
[ -f "$ref/rhel/nmap4-run1.txt" ] && [ -f "$ref/windows/nmap4-run1.txt" ] || { echo "no real-host records in $ref" >&2; exit 1; }
rd() { $T 'echo "emu_kind $(sysctl -n net.ipv4.tcp_emu_kind)"'; }

step "0 environment, build and load"
{ echo "== date"; date -u
  echo "== command: $0 $*"
  echo "== source here"; wc -l ../linux/aod_linux.c ../linux/aod.h
  echo "== tools"; nmap --version | head -1; p0f 2>&1 | head -1; tshark --version | head -1
  echo "== guest"; $T 'uname -a; . /etc/os-release; echo "$PRETTY_NAME"; gcc --version | head -1; ethtool -k ens4 | grep "tcp-segmentation-offload\|generic-segmentation-offload\|generic-receive-offload\|tx-checksumming"'
  echo "== modules loaded on the guest at the start (lsmod)"; $T lsmod
  echo "== build and load (build-linux2.sh load)"; ./build-linux2.sh load; echo "build-linux2.sh exit $?"
  echo "== reference: $ref"
} > "$out/environment.txt" 2>&1
grep -q 'build-linux2.sh exit 0' "$out/environment.txt" || { echo "the module did not build or load; see $out/environment.txt" >&2; exit 1; }
prev=$($T 'sysctl -n net.ipv4.tcp_emu_kind') || exit 1

step "1 Linux guest, settings 0 6 7 8"; ./fingerprint-linux.sh "$out/fp" $n "0 6 7 8" >> "$log" 2>&1
step "2 sequence numbers and IP ID of the Linux guest under personalities 7 and 8"
mkdir -p "$out/iss" "$out/ipid"
for k in 7 8; do
  $T "sudo sysctl -qw net.ipv4.tcp_emu_kind=$k" || exit 1
  { echo "# command: iss-sample.sh $out/iss setting$k $dev $g4 22"
    echo "# setting read before the series: $(rd)"
    ./iss-sample.sh "$out/iss" setting$k $dev $g4 22
    echo "# setting read after the series: $(rd)"; } > "$out/iss/setting$k.txt" 2>&1
  { echo "# command: ipid-sample.sh $out/ipid setting$k $dev $g4 22 23"
    echo "# setting read before the series: $(rd)"
    ./ipid-sample.sh "$out/ipid" setting$k $dev $g4 22 23
    echo "# setting read after the series: $(rd)"; } > "$out/ipid/setting$k.txt" 2>&1
  cat "$out/iss/setting$k.txt" "$out/ipid/setting$k.txt" >> "$log"
done
$T "sudo sysctl -qw net.ipv4.tcp_emu_kind=$prev"
step "3 figures"; ./figures-linux.sh "$out" "$ref" >> "$log" 2>&1
step "4 first-try count"; ./tries-linux.sh "$out/tries" $nt >> "$log" 2>&1
step "5 namespace"; ./rescan-netns-linux.sh "$out/netns" >> "$log" 2>&1
{ echo "== modules loaded on the guest just before the overhead stage (lsmod)"; date -u; $T lsmod; } >> "$out/environment.txt" 2>&1
if $T 'lsmod | grep -q "^nf_conntrack "'; then
  echo "refused: nf_conntrack is loaded on the guest, so the overhead and the hook timing would not be measured on a clean guest. Reboot the guest (./ssh-linux2.sh sudo reboot) and run this script again." | tee -a "$log" >&2
  echo "stopped before the overhead stage: nf_conntrack is loaded" >> "$out/environment.txt"
  exit 1
fi
step "6 overhead"; ./overhead-linux.sh "$out/overhead" $rounds >> "$log" 2>&1
step "7 hook timing"; ./hooktime-linux.sh "$out/hooktime" $conns >> "$log" 2>&1
step "comparison"
./compare-linux.sh "$out" "$ref" >> "$log" 2>&1
step "8 functional tests"; ./linux-parity-tests.sh "$out/tests" >> "$log" 2>&1
{ echo "== at the end"; date -u; $T 'lsmod | grep aod; sysctl net.ipv4.tcp_emu_kind; sudo dmesg | grep -c -i "oops\|BUG:\|WARNING:\|general protection\|soft lockup"'
  echo "(the last number: lines of the kernel log of the guest that name an error)"; echo finished; } >> "$out/environment.txt" 2>&1
step "finished"; echo "results: $out (compare.txt, fp/summary.txt, tries/summary.txt, netns/summary.txt, tests/summary.txt, overhead/summary.txt, hooktime/summary.txt, figures/)"
