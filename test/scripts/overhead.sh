#!/bin/sh
# Usage: overhead.sh outdir [rounds]
# Measures what the module costs, over IPv4 and over IPv6.
# Conditions, in this order, repeated `rounds` times (default 5):
#   none  module not loaded        0   loaded, personality off
#   6 7 8 personality set          6i 8i  the same with emu_isn=1
# Per condition and protocol: iperf3 for 10 s in each direction, 5000 TCP
# connections opened and reset (conn.py, conn6.py), 3000 pings.
# environment.txt holds the versions and the checksums of the module files.
cd "$(dirname "$0")"
out=${1:?usage: overhead.sh outdir [rounds]}; rounds=${2:-5}; mkdir -p "$out"
T=./ssh-target.sh; dev=aodtap0; g4=10.99.0.2; g6=fe80::5054:ff:fea0:d002
ip3="env LD_LIBRARY_PATH=$PWD/tools/root/usr/lib/x86_64-linux-gnu $PWD/tools/root/usr/bin/iperf3"
prev=$($T 'sysctl -n net.inet.tcp.emu_kind') || exit 1
{ echo "== date"; date -u; echo "== prober"; uname -r; $ip3 --version | head -1
  echo "== guest"; $T 'uname -r; sha256 /root/aod/aod.c /root/aod/aod.h /root/aod/aod.ko; kldstat | grep aod; iperf3 --version | head -1; sysctl hw.ncpu hw.physmem'
  echo "== rounds: $rounds; setting before the series: $prev"; } > "$out/environment.txt" 2>&1
$T 'pkill iperf3; pkill -F /tmp/inetd-perf.pid 2>/dev/null
  printf "discard stream tcp nowait root internal\ndiscard stream tcp6 nowait root internal\n" > /tmp/inetd-perf.conf
  inetd -R 0 -s 0 -c 0 -p /tmp/inetd-perf.pid /tmp/inetd-perf.conf
  daemon -f iperf3 -s; sleep 1'
setcfg() {
	case $1 in
	none)	# First switch the option off, in a connection of its own: a connection
		# accepted while emu_isn=1 has shaped sequence numbers and stops
		# working when the module goes away.
		$T 'sysctl -q net.inet.tcp.emu_isn=0 >/dev/null 2>&1; true'
		$T 'kldunload aod 2>/dev/null; true' ;;
	*i) $T "kldstat -q -n aod.ko || kldload /root/aod/aod.ko; sysctl -q net.inet.tcp.emu_kind=${1%i} net.inet.tcp.emu_isn=1 >/dev/null" ;;
	*) $T "kldstat -q -n aod.ko || kldload /root/aod/aod.ko; sysctl -q net.inet.tcp.emu_kind=$1 net.inet.tcp.emu_isn=0 >/dev/null" ;;
	esac
}
r=1
while [ $r -le $rounds ]; do
	for c in none 0 6 7 8 6i 8i; do
		setcfg $c
		p=$out/$c-r$r
		echo "kldstat: $($T 'kldstat -q -n aod.ko && echo loaded || echo absent'); settings: $($T 'sysctl -n net.inet.tcp.emu_kind net.inet.tcp.emu_isn 2>/dev/null | tr "\n" " "')" > $p-settings.txt
		$ip3 -4 -c $g4 -t 10 -J > $p-v4-toguest.json 2>&1
		$ip3 -4 -c $g4 -t 10 -J -R > $p-v4-fromguest.json 2>&1
		python3 conn.py 5000 > $p-v4-conn.json 2>&1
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
$T "pkill iperf3; pkill -F /tmp/inetd-perf.pid; sysctl net.inet.tcp.emu_kind=$prev" >> "$out/environment.txt" 2>&1
echo finished >> "$out/environment.txt"
python3 overhead-table.py "$out" | tee "$out/summary.txt"
