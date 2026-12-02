#!/bin/sh
# Usage: rescan-netns-linux.sh outdir
# As rescan-netns.sh, for the module that build-linux2.sh built and loaded
# (~/aod-parity/linux on the guest linux2, or ~/$AOD_LINUX_DIR): scans a
# network namespace c1 (10.99.0.26) with Nmap, first unset (0) and then set
# to 8, over IPv4 and IPv6, and the guest itself (0). Beside each output it
# stores the command line and a reading of the settings. IPv4: ten scans of
# c1 set to 8, five of the others; IPv6: five each. The namespace and the
# second address of the prober are removed at the end, and the setting of
# the host is put back.
cd "$(dirname "$0")"
out=${1:?usage: rescan-netns-linux.sh outdir}; mkdir -p "$out"
T=./ssh-linux2.sh; D=${AOD_LINUX_DIR:-aod-parity/linux}
$T 'lsmod | grep -q "^aod_linux "' || { echo "the module is not loaded on linux2 (build-linux2.sh load)" >&2; exit 1; }
prev=$($T 'sysctl -n net.ipv4.tcp_emu_kind') || exit 1
$T 'sudo ip netns add c1 2>/dev/null
sudo ip link add mv1 link ens4 type macvlan mode bridge 2>/dev/null && sudo ip link set mv1 netns c1
sudo ip netns exec c1 ip link set lo up
sudo ip netns exec c1 ip addr replace 10.99.0.26/30 dev mv1
sudo ip netns exec c1 ip link set mv1 up
sudo test -s /run/sshd-c1.pid || sudo ip netns exec c1 /usr/sbin/sshd -o PidFile=/run/sshd-c1.pid
sleep 3; sudo ip netns exec c1 ip -br addr; sudo ip netns exec c1 ss -ltn' > "$out/setup.txt" 2>&1
{
echo "== date"; date -u
echo "== nmap"; nmap --version | head -1
echo "== guest"; $T "uname -r; lsmod | grep aod; echo loaded srcversion \$(sudo cat /sys/module/aod_linux/srcversion), file srcversion \$(modinfo -F srcversion ./aod_linux.ko)"
echo "== setting of the host before the series: emu_kind $prev"
} > "$out/environment.txt" 2>&1
sudo -n ip link set aodtap3 up; sudo -n ip addr replace 10.99.0.25/30 dev aodtap3
a6c=$($T "sudo ip netns exec c1 ip -6 -o addr show dev mv1 scope link" | awk '{sub(/\/.*/,"",$4);print $4}')
a6h=$($T "ip -6 -o addr show dev ens4 scope link" | awk '{sub(/\/.*/,"",$4);print $4}')
echo "c1 $a6c host $a6h" >> "$out/setup.txt"
rd() { echo "host $($T 'sysctl -n net.ipv4.tcp_emu_kind'), c1 $($T 'sudo ip netns exec c1 sysctl -n net.ipv4.tcp_emu_kind')"; }
scan() { # name addr4 addr6 label n4 n6
  name=$1; a4=$2; a6=$3; k=$4; n4=$5; n6=$6
  i=1; while [ $i -le $n4 ]; do
    { echo "# command: nmap -O -n -Pn -p 22,23 --osscan-guess $a4"; echo "# settings read before the scan: $(rd)"
      sudo -n nmap -O -n -Pn -p 22,23 --osscan-guess $a4; } > "$out/$name-kind$k-run$i-nmap4.txt" 2>&1
    i=$((i+1)); done
  i=1; while [ $i -le $n6 ]; do
    { echo "# command: nmap -6 -O -n -Pn -p 22,23 --osscan-guess $a6%aodtap3"; echo "# settings read before the scan: $(rd)"
      sudo -n nmap -6 -O -n -Pn -p 22,23 --osscan-guess $a6%aodtap3; } > "$out/$name-kind$k-run$i-nmap6.txt" 2>&1
    i=$((i+1)); done
}
$T 'sudo sysctl -w net.ipv4.tcp_emu_kind=0; sudo ip netns exec c1 sysctl -w net.ipv4.tcp_emu_kind=0' >> "$out/setup.txt" 2>&1
scan c1 10.99.0.26 $a6c 0 5 5
scan host 10.99.0.22 $a6h 0 5 5
$T 'sudo ip netns exec c1 sysctl -w net.ipv4.tcp_emu_kind=8' >> "$out/setup.txt" 2>&1
scan c1 10.99.0.26 $a6c 8 10 5
scan host 10.99.0.22 $a6h 0with-c1-set 5 5
{ for s in c1-kind0 host-kind0 c1-kind8 host-kind0with-c1-set; do for v in 4 6; do
    echo "=== $s, IPv$v:"
    grep -h '^OS details\|^No exact OS matches\|^No OS matches\|^Aggressive OS guesses\|^Running (JUST GUESSING)\|^Too many' "$out"/$s-run*-nmap$v.txt | cut -c1-110 | sort | uniq -c
    echo "    settings read before these scans:"; grep -h '^# settings read' "$out"/$s-run*-nmap$v.txt | sort | uniq -c
  done; done; } > "$out/summary.txt" 2>&1
$T "sudo pkill -F /run/sshd-c1.pid; sudo rm -f /run/sshd-c1.pid; sudo ip netns del c1; sudo sysctl -w net.ipv4.tcp_emu_kind=$prev" >> "$out/setup.txt" 2>&1
sudo -n ip addr del 10.99.0.25/30 dev aodtap3 2>/dev/null
echo finished >> "$out/setup.txt"; cat "$out/summary.txt"
