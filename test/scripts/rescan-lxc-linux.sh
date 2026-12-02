#!/bin/sh
# Usage: rescan-lxc-linux.sh outdir
# As rescan-netns-linux.sh, with the LXC container hp in place of the network
# namespace c1: scans the container with Nmap, first unset (0) and then set
# to 8 in the container's network namespace, over IPv4 and IPv6, and the
# guest itself (0).  IPv4: ten scans of hp set to 8, five of the others;
# IPv6: five each.  Same Nmap command lines as rescan-netns-linux.sh.
# The container is reached without NAT: it gets a second interface, a macvlan
# on ens4 (mv2), with 10.99.0.34/30; the prober gets 10.99.0.33/30 on aodtap3.
# (rescan-netns-linux.sh uses 10.99.0.25 and .26, mv1; 10.99.0.28/30 is
# aodtap4.  10.99.0.32/30 was unused on 2026-12-01.)
# The module must be loaded (build-linux2.sh load); this script does not load
# it.  lxcfs, lxc-net and the container are started if they are not running
# and stopped again at the end; the interface, the prober's address and the
# container's setting are removed; the host's setting is put back.
# lxc-net loads nf_conntrack: reboot the guest before the overhead measurement.
cd "$(dirname "$0")"
out=${1:?usage: rescan-lxc-linux.sh outdir}; mkdir -p "$out"
T=./ssh-linux2.sh; D=${AOD_LINUX_DIR:-aod-parity/linux}
$T 'lsmod | grep -q "^aod_linux "' || { echo "the module is not loaded on linux2 (build-linux2.sh load)" >&2; exit 1; }
prev=$($T 'sysctl -n net.ipv4.tcp_emu_kind') || exit 1
was=$($T 'sudo lxc-info -n hp -sH') || { echo "no container hp on linux2" >&2; exit 1; }
$T 'echo "services before: lxcfs $(systemctl is-active lxcfs), lxc-net $(systemctl is-active lxc-net); hp $(sudo lxc-info -n hp -sH)"
[ "$(sudo lxc-info -n hp -sH)" = RUNNING ] || { sudo systemctl start lxcfs.service lxc-net.service; sudo lxc-start -n hp; }
i=0; while [ $i -lt 60 ] && [ -z "$(sudo lxc-info -n hp -iH | grep "^10\.0\.3\.")" ]; do sleep 1; i=$((i+1)); done
p=$(sudo lxc-info -n hp -pH); echo "pid of the init of hp: $p"
sudo ip link add mv2 link ens4 type macvlan mode bridge 2>/dev/null && sudo ip link set mv2 netns $p
sudo nsenter -t $p -n ip addr replace 10.99.0.34/30 dev mv2
sudo nsenter -t $p -n ip link set mv2 up
sleep 3; sudo nsenter -t $p -n ip -br addr; sudo nsenter -t $p -n ss -ltn' > "$out/setup.txt" 2>&1
P="sudo nsenter -t \$(sudo lxc-info -n hp -pH) -n"
{
echo "== date"; date -u
echo "== command: $0 $*"
echo "== nmap"; nmap --version | head -1
echo "== guest"; $T "uname -r; lsmod | grep aod; echo loaded srcversion \$(sudo cat /sys/module/aod_linux/srcversion), file srcversion \$(modinfo -F srcversion ./aod_linux.ko); lxc-start --version; sudo cat /var/lib/lxc/hp/config"
echo "== setting of the host before the series: emu_kind $prev; container before the series: $was"
} > "$out/environment.txt" 2>&1
sudo -n ip link set aodtap3 up; sudo -n ip addr replace 10.99.0.33/30 dev aodtap3
a6c=$($T "$P ip -6 -o addr show dev mv2 scope link" | awk '{sub(/\/.*/,"",$4);print $4}')
a6h=$($T "ip -6 -o addr show dev ens4 scope link" | awk '{sub(/\/.*/,"",$4);print $4}')
echo "hp $a6c host $a6h" >> "$out/setup.txt"
[ -n "$a6c" ] || echo "no link-local address in the container; the IPv6 scans of hp will fail" >> "$out/setup.txt"
rd() { echo "host $($T 'sysctl -n net.ipv4.tcp_emu_kind'), hp $($T "$P sysctl -n net.ipv4.tcp_emu_kind")"; }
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
$T "sudo sysctl -w net.ipv4.tcp_emu_kind=0; $P sysctl -w net.ipv4.tcp_emu_kind=0" >> "$out/setup.txt" 2>&1
scan hp 10.99.0.34 $a6c 0 5 5
scan host 10.99.0.22 $a6h 0 5 5
$T "$P sysctl -w net.ipv4.tcp_emu_kind=8" >> "$out/setup.txt" 2>&1
scan hp 10.99.0.34 $a6c 8 10 5
scan host 10.99.0.22 $a6h 0with-hp-set 5 5
{ for s in hp-kind0 host-kind0 hp-kind8 host-kind0with-hp-set; do for v in 4 6; do
    echo "=== $s, IPv$v:"
    grep -h '^OS details\|^No exact OS matches\|^No OS matches\|^Aggressive OS guesses\|^Running (JUST GUESSING)\|^Too many' "$out"/$s-run*-nmap$v.txt | cut -c1-110 | sort | uniq -c
    echo "    settings read before these scans:"; grep -h '^# settings read' "$out"/$s-run*-nmap$v.txt | sort | uniq -c
  done; done; } > "$out/summary.txt" 2>&1
$T "$P sysctl -w net.ipv4.tcp_emu_kind=0; $P ip link del mv2; sudo sysctl -w net.ipv4.tcp_emu_kind=$prev
[ '$was' = RUNNING ] || { sudo lxc-stop -n hp; sudo systemctl stop lxc-net.service lxcfs.service; }
echo \"services after: lxcfs \$(systemctl is-active lxcfs), lxc-net \$(systemctl is-active lxc-net); hp \$(sudo lxc-info -n hp -sH); nf_conntrack lines of lsmod: \$(lsmod | grep -c nf_conntrack)\"" >> "$out/setup.txt" 2>&1
sudo -n ip addr del 10.99.0.33/30 dev aodtap3 2>/dev/null
echo finished >> "$out/setup.txt"; cat "$out/summary.txt"
