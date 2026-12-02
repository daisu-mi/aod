#!/bin/sh
# Usage: overhead-linux.sh outdir [rounds]
# overhead.sh for the Linux module on the guest linux2: the same conditions,
# order, tools, durations and counts, and the same names of the output
# files, so that overhead-table.py reads them.
# Conditions, in this order, repeated `rounds` times (default 5):
#   none  module not loaded        0   loaded, personality off
#   6 7 8 personality set
# Per condition and protocol: iperf3 for 10 s in each direction, 5000 TCP
# connections opened and reset (conn4-any.py, conn6.py), 3000 pings.
# What stands in for what the FreeBSD guest has and Ubuntu has not:
#   discard service of inetd -> linux-discard.c, built on the guest, port 9
#   iperf3 package           -> the iperf3 the prober uses (tools/root),
#                               copied to the guest; nothing is installed
# environment.txt holds the versions and the checksums of the module files.
cd "$(dirname "$0")"
out=${1:?usage: overhead-linux.sh outdir [rounds]}; rounds=${2:-5}; mkdir -p "$out"
T=./ssh-linux2.sh; dev=aodtap3; g4=10.99.0.22; g6=fe80::5054:ff:fea0:d022; D=${AOD_LINUX_DIR:-aod-parity/linux}
ip3="env LD_LIBRARY_PATH=$PWD/tools/root/usr/lib/x86_64-linux-gnu $PWD/tools/root/usr/bin/iperf3"
gip3="env LD_LIBRARY_PATH=/tmp/aod-tools/root/usr/lib/x86_64-linux-gnu /tmp/aod-tools/root/usr/bin/iperf3"
SO="-i id_vm -P 2224 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentityAgent=none -o IdentitiesOnly=yes"
prev=$($T 'sysctl -n net.ipv4.tcp_emu_kind') || { echo "the guest linux2 does not answer or the module is not loaded" >&2; exit 1; }
$T 'mkdir -p /tmp/aod-tools' && scp -q -r $SO tools/root linux-discard.c ubuntu@127.0.0.1:/tmp/aod-tools/ || exit 1
$T "cd /tmp/aod-tools && gcc -O2 -Wall -o linux-discard linux-discard.c
  sudo sh -c 'test -f /tmp/aod-discard.pid && kill \$(cat /tmp/aod-discard.pid) 2>/dev/null; test -f /tmp/aod-iperf3.pid && kill \$(cat /tmp/aod-iperf3.pid) 2>/dev/null; true'
  sudo sh -c 'setsid /tmp/aod-tools/linux-discard 9 >/dev/null 2>&1 < /dev/null & echo \$! > /tmp/aod-discard.pid'
  $gip3 -s -D -I /tmp/aod-iperf3.pid; sleep 1; ss -ltn | grep -q ':9 ' && ss -ltn | grep -q ':5201 '" || { echo "the discard service or iperf3 did not start on the guest" >&2; exit 1; }
{ echo "== date"; date -u; echo "== prober"; uname -r; $ip3 --version | head -1
  echo "== guest"; $T "uname -r; lsmod | grep aod; $gip3 --version | head -1; echo cpus \$(nproc); grep MemTotal /proc/meminfo"
  echo "== rounds: $rounds; setting before the series: $prev"; } > "$out/environment.txt" 2>&1
setcfg() {
	case $1 in
	none)	# First switch the personality off, in a connection of its own: a
		# connection accepted under the Windows personality has imitated
		# sequence numbers and stops working when the module goes away.
		$T 'sudo sysctl -qw net.ipv4.tcp_emu_kind=0 >/dev/null 2>&1; true'
		$T 'sudo rmmod aod_linux 2>/dev/null; true' ;;
	*) $T "lsmod | grep -q '^aod_linux ' || sudo insmod ~/$D/aod_linux.ko; sudo sysctl -qw net.ipv4.tcp_emu_kind=$1 >/dev/null" ;;
	esac
}
r=1
while [ $r -le $rounds ]; do
	for c in none 0 6 7 8; do
		setcfg $c
		p=$out/$c-r$r
		echo "module: $($T "lsmod | grep -q '^aod_linux ' && echo loaded || echo absent"); setting: $($T 'sysctl -n net.ipv4.tcp_emu_kind 2>/dev/null')" > $p-settings.txt
		$ip3 -4 -c $g4 -t 10 -J > $p-v4-toguest.json 2>&1
		$ip3 -4 -c $g4 -t 10 -J -R > $p-v4-fromguest.json 2>&1
		python3 conn4-any.py 5000 $g4 > $p-v4-conn.json 2>&1
		sudo -n ping -q -c 3000 -i 0.002 $g4 | tail -1 > $p-v4-ping.txt 2>&1
		$ip3 -6 -c $g6%$dev -t 10 -J > $p-v6-toguest.json 2>&1
		$ip3 -6 -c $g6%$dev -t 10 -J -R > $p-v6-fromguest.json 2>&1
		python3 conn6.py 5000 $g6 $dev > $p-v6-conn.json 2>&1
		sudo -n ping -6 -q -c 3000 -i 0.002 $g6%$dev | tail -1 > $p-v6-ping.txt 2>&1
		echo "round $r condition $c done"
	done
	r=$((r + 1))
done
setcfg 0
$T "sudo sh -c 'kill \$(cat /tmp/aod-discard.pid) \$(cat /tmp/aod-iperf3.pid); rm -f /tmp/aod-discard.pid /tmp/aod-iperf3.pid'; rm -rf /tmp/aod-tools; sudo sysctl -w net.ipv4.tcp_emu_kind=$prev" >> "$out/environment.txt" 2>&1
echo finished >> "$out/environment.txt"
python3 overhead-table.py "$out" | tee "$out/summary.txt"
