#!/bin/sh
# Usage: perf6.sh [rounds] [outdir]
# The cost runs of perf.sh over IPv6 (link-local address of the guest):
# conditions none (module not loaded), 0, 6, 7, 8, in that order, repeated.
cd "$(dirname "$0")"
rounds=${1:-5}
out=${2:-../test/perf6}; mkdir -p $out
a6=fe80::5054:ff:fea0:d002; dev=aodtap0
ip3="env LD_LIBRARY_PATH=$PWD/tools/root/usr/lib/x86_64-linux-gnu $PWD/tools/root/usr/bin/iperf3"

./ssh-target.sh 'pkill iperf3; pkill -F /tmp/inetd-perf.pid 2>/dev/null
  echo "discard stream tcp6 nowait root internal" > /tmp/inetd-perf.conf
  inetd -R 0 -s 0 -c 0 -p /tmp/inetd-perf.pid /tmp/inetd-perf.conf
  daemon -f iperf3 -s -6; sleep 1'

setcfg() {
	if [ "$1" = none ]; then
		./ssh-target.sh 'kldunload aod 2>/dev/null; true'
	else
		./ssh-target.sh "kldstat -q -n aod.ko || kldload /root/aod/aod.ko; sysctl -q net.inet.tcp.emu_kind=$1 >/dev/null"
	fi
}

r=1
while [ $r -le $rounds ]; do
	for c in none 0 6 7 8; do
		setcfg $c
		p=$out/$c-r$r
		$ip3 -6 -c $a6%$dev -t 10 -J > $p-send.json 2>&1       # prober to guest
		$ip3 -6 -c $a6%$dev -t 10 -J -R > $p-recv.json 2>&1    # guest to prober
		python3 conn6.py 5000 $a6 $dev > $p-conn.json 2>&1
		sudo -n ping -6 -q -c 3000 -i 0.002 $a6%$dev | tail -1 > $p-ping.txt 2>&1
		echo "round $r cfg $c done"
	done
	r=$((r + 1))
done
setcfg 0
./ssh-target.sh 'pkill iperf3; pkill -F /tmp/inetd-perf.pid'
