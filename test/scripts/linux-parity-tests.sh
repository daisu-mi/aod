#!/bin/sh
# Usage: linux-parity-tests.sh outdir
# Functional tests of the Linux module on the guest linux2 (10.99.0.22 on
# aodtap3): what the fingerprints do not show. The module must be loaded
# (build-linux2.sh). Each test writes one file into outdir; summary.txt has
# one line per check, starting with PASS or FAIL.
#   1 reset     a reset with a wrong number does not stop a translated
#               connection, also when the table is full; a full table gives no
#               new numbers until entries are 60 s old; a connection opened
#               under setting 8 goes on after the setting is switched to 0
#   2 finport   connections from one source port, each closed with FINs, get
#               a new number each, growing at the clock rate (IPv4 and IPv6)
#   3 quick     6,000 quick connections closed with resets (IPv4 and IPv6)
#   4 bulk      a 200 MB file to the guest and back with scp under setting 8,
#               IPv4 and IPv6, once more with 1 % of the guest's packets lost
#               (so that SACK blocks come back), checksums compared
#   5 conntrack the same connection with connection tracking loaded in the
#               guest and a rule that drops what it calls invalid
#   6 netns     a namespace c1 set to 8 while the host is 0: sequence numbers
#               of each
#   7 unload    unload and load with a translated connection open and the
#               namespace present and set; make and remove a namespace
# Only 10.99.0.22, 10.99.0.26 and the link-local address of the guest on
# aodtap3 are contacted. The setting is put back to what it was.
cd "$(dirname "$0")"
out=${1:?usage: linux-parity-tests.sh outdir}; mkdir -p "$out"
case "$out" in /*) ;; *) out="$PWD/$out";; esac
T=./ssh-linux2.sh; dev=aodtap3; g4=10.99.0.22; g6=fe80::5054:ff:fea0:d022; D=${AOD_LINUX_DIR:-aod-parity/linux}
SSHO="-i id_vm -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentityAgent=none -o IdentitiesOnly=yes -o ConnectTimeout=10"
port=9099; tmp=$(mktemp -d); sum="$out/summary.txt"; : > "$sum"
rd() { $T 'echo "emu_kind $(sysctl -n net.ipv4.tcp_emu_kind)"'; }
set_kind() { $T "sudo sysctl -qw net.ipv4.tcp_emu_kind=$1" || exit 1; }
check() { # condition-result text
  if [ "$1" = 0 ]; then echo "PASS $2" | tee -a "$sum"; else echo "FAIL $2" | tee -a "$sum"; fi; }
oops() { $T "sudo dmesg | grep -c -i 'oops\|BUG:\|WARNING:\|general protection\|soft lockup\|aod_'"; }
synacks() { # pcap -> csv (as iss-sample.sh)
  { echo "trial,seconds,prober_port,isn"
    tshark -r - -Y 'tcp.flags.syn==1 && tcp.flags.ack==1' -o tcp.relative_sequence_numbers:FALSE \
      -T fields -E separator=, -e frame.time_relative -e tcp.dstport -e tcp.seq < "$1" 2>/dev/null |
      awk -F, 'NR==1{t0=$1} {printf "%d,%.6f,%s,%s\n", NR, $1-t0, $2, $3}'; } > "$2"; }
finseries() { # name addr source-port count: capture a series from one source port, write csv, print the rate line
  pcap="$out/$1.pcap"
  sudo -n tcpdump -q -ni $dev -w "$pcap" "tcp and port $port" 2>/dev/null & cap=$!
  sleep 1
  echo "# command: linux-parity-client.py fin $2 $port $4 $3 0.1   (capture: tcpdump -ni $dev tcp and port $port)"
  echo "# setting read before the series: $(rd)"
  python3 linux-parity-client.py fin $2 $port $4 $3 0.1
  sleep 1; sudo -n kill $cap 2>/dev/null; wait $cap 2>/dev/null; sudo -n chown $(id -u) "$pcap"
  synacks "$pcap" "$out/$1.csv"; python3 series-rate.py "$out/$1.csv"
}
clock_ok() { # csv: every step grows at 333,333 per second within 1 %
  python3 - "$1" <<'PY'
import csv, sys
r = list(csv.DictReader(open(sys.argv[1])))
v = [int(x["isn"]) for x in r]; t = [float(x["seconds"]) for x in r]
rate = [((b - a) % 2**32) / (tb - ta) for a, b, ta, tb in zip(v, v[1:], t, t[1:]) if tb > ta]
sys.exit(0 if len(rate) >= 10 and all(330000 <= x <= 336667 for x in rate) else 1)
PY
}
prev=$($T 'sysctl -n net.ipv4.tcp_emu_kind') || { echo "the guest linux2 does not answer or the module is not loaded" >&2; exit 1; }
# start from an empty table, so that test 1 fills it with its own connections
$T "cd ~/$D && sudo rmmod aod_linux && sudo insmod aod_linux.ko" || { echo "cannot reload the module" >&2; exit 1; }
before=$(oops)
{ echo "== date"; date -u
  echo "== guest"; $T "uname -r; lsmod | grep aod; echo loaded srcversion \$(sudo cat /sys/module/aod_linux/srcversion), file srcversion \$(modinfo -F srcversion ./aod_linux.ko)"
  echo "== setting before the tests: emu_kind $prev"; } > "$out/environment.txt" 2>&1
scp -q -P 2224 $SSHO linux-closer.py ubuntu@127.0.0.1:/tmp/linux-closer.py || exit 1
$T "test -f /tmp/linux-closer.pid && kill \$(cat /tmp/linux-closer.pid) 2>/dev/null; setsid nohup python3 /tmp/linux-closer.py $port >/dev/null 2>&1 < /dev/null & echo \$! > /tmp/linux-closer.pid; sleep 1; ss -ltn | grep -q ':$port '" || { echo "the test listener did not start on the guest" >&2; exit 1; }

echo "=== 1 reset"
{ set_kind 8; echo "# setting read at the start: $(rd)"
  mkfifo "$tmp/fifo"
  sudo -n tcpdump -q -ni $dev -w "$out/1-reset.pcap" "tcp and port 41000" 2>/dev/null & rcap=$!
  sleep 1
  echo "# command: linux-parity-client.py hold $g4 22 41000 fifo"
  python3 linux-parity-client.py hold $g4 22 41000 "$tmp/fifo" > "$tmp/hold.txt" 2>&1 & hold=$!
  exec 9<> "$tmp/fifo"; sleep 2
  echo "# command: nping --tcp --flags rst -g 41000 -p 22 --seq 305419896 -c 1 $g4   (a reset from the prober's address and port with a number the guest did not acknowledge)"
  sudo -n nping --tcp --flags rst -g 41000 -p 22 --seq 305419896 -c 1 $g4 2>&1 | grep -i 'sent\|rcvd'
  echo "# command: linux-parity-client.py fill $g4 $port 16000 12000   (16,000 connections from 16,000 source ports, more than the table holds, each closed with FINs)"
  python3 linux-parity-client.py fill $g4 $port 16000 12000 | tee "$tmp/fill.txt"
  filled=$(date +%s)
  finseries 1-full $g4 40002 20
  echo "after the reset and the fill" >&9; sleep 3
  set_kind 0; echo "# setting now: $(rd)"
  echo "after the setting was switched to 0" >&9; sleep 3
  exec 9>&-; wait $hold; cat "$tmp/hold.txt"
  sleep 1; sudo -n kill $rcap 2>/dev/null; wait $rcap 2>/dev/null; sudo -n chown $(id -u) "$out/1-reset.pcap"
  set_kind 8
  w=$((filled + 66 - $(date +%s))); [ $w -gt 0 ] && sleep $w
  echo "# 66 s after the fill"
  finseries 1-after66 $g4 40003 20
} > "$out/1-reset.txt" 2>&1
grep -q '"step": "after the reset and the fill", "sent": true' "$out/1-reset.txt"; check $? "1 a translated connection passes data after a reset with a wrong number, with the table full"
grep -q '"step": "after the setting was switched to 0", "sent": true' "$out/1-reset.txt"; check $? "1 a connection opened under setting 8 goes on after the setting is switched to 0"
grep -q '"failed": 0, "no_fin_from_guest": 0' "$tmp/fill.txt"; check $? "1 16,000 connections closed with FINs, none failed"
clock_ok "$out/1-full.csv"; [ $? != 0 ]; check $? "1 with the table full and no entry older than 60 s, a new connection keeps the kernel's number (not the 3 microsecond clock)"
clock_ok "$out/1-after66.csv"; check $? "1 66 s later new connections get imitated numbers again"

echo "=== 2 finport"
{ set_kind 8
  finseries 2-finport-v4 $g4 40001 100
  finseries 2-finport-v6 $g6%$dev 40001 100
} > "$out/2-finport.txt" 2>&1
for v in v4 v6; do
  [ "$(wc -l < "$out/2-finport-$v.csv")" = 101 ] && clock_ok "$out/2-finport-$v.csv"
  check $? "2 100 connections from one source port closed with FINs, $v: 100 numbers, every step at 333,333 per second within 1 %"
done

echo "=== 3 quick"
{ set_kind 8; echo "# setting read before: $(rd)"
  echo "# command: linux-parity-client.py quick $g4 $port 6000"
  python3 linux-parity-client.py quick $g4 $port 6000
  echo "# command: linux-parity-client.py quick $g6%$dev $port 6000"
  python3 linux-parity-client.py quick $g6%$dev $port 6000
  echo "# afterwards, a connection to the SSH server of the guest:"
  ssh $SSHO ubuntu@$g4 'echo ssh over IPv4 works' 2>&1
  ssh -6 $SSHO ubuntu@$g6%$dev 'echo ssh over IPv6 works' 2>&1
} > "$out/3-quick.txt" 2>&1
[ "$(grep -c '"opened": 6000, "failed": 0' "$out/3-quick.txt")" = 2 ]; check $? "3 6,000 quick connections over IPv4 and 6,000 over IPv6, none failed"
[ "$(grep -c 'ssh over IPv. works' "$out/3-quick.txt")" = 2 ]; check $? "3 SSH works afterwards over both"

echo "=== 4 bulk"
{ set_kind 8; echo "# setting read before: $(rd)"
  head -c 209715200 /dev/urandom > "$tmp/big"; h0=$(sha256sum < "$tmp/big" | cut -d' ' -f1); echo "file: 209715200 random bytes, sha256 $h0"
  bulk() { # label address
    echo "# command: scp big ubuntu@[$2]:/tmp/aod-big; scp ubuntu@[$2]:/tmp/aod-big back   ($1)"
    sudo -n tcpdump -q -s 80 -ni $dev -w "$tmp/bulk-$1.pcap" "tcp and src port 22" 2>/dev/null & bcap=$!
    scp -q $SSHO "$tmp/big" "ubuntu@[$2]:/tmp/aod-big" 2>&1; echo "to the guest: scp exit $?"
    hg=$(ssh $SSHO "ubuntu@$2" 'sha256sum < /tmp/aod-big' | cut -d' ' -f1)
    rm -f "$tmp/back"; scp -q $SSHO "ubuntu@[$2]:/tmp/aod-big" "$tmp/back" 2>&1; echo "from the guest: scp exit $?"
    hb=$(sha256sum < "$tmp/back" | cut -d' ' -f1)
    sleep 1; sudo -n kill $bcap 2>/dev/null; wait $bcap 2>/dev/null
    [ "$h0" = "$hg" ] && [ "$h0" = "$hb" ] && echo "BULK-OK $1: the three checksums are equal" || echo "BULK-BAD $1: on the guest $hg, back $hb"
    # what the prober received from the guest: packets by TTL or hop limit, and how many were larger than one segment
    sudo -n cat "$tmp/bulk-$1.pcap" | tshark -r - -T fields -e ip.ttl -e ipv6.hlim -e frame.len 2>/dev/null |
      awk '{t=$1; n[t]++; if ($2>1514) big[t]++} END {for (t in n) printf "packets from the guest with TTL or hop limit %s: %d, of them longer than 1514 bytes (segmentation bursts): %d\n", t, n[t], big[t]}'
    sudo -n rm -f "$tmp/bulk-$1.pcap"
  }
  bulk IPv4 $g4
  bulk IPv6 $g6%$dev
  echo "# the same with 1 % of the packets the guest sends lost (tc netem on the guest's interface), so that the prober reports gaps with SACK"
  $T 'sudo tc qdisc add dev ens4 root netem loss 1%; tc qdisc show dev ens4'
  bulk IPv4-loss $g4
  bulk IPv6-loss $g6%$dev
  $T 'tc -s qdisc show dev ens4 | head -3; sudo tc qdisc del dev ens4 root; rm -f /tmp/aod-big; nstat -az TcpExtTCPSACKRecovery TcpExtTCPSackRecoveryFail TcpExtTCPLostRetransmit TcpRetransSegs TcpExtTCPSackShiftFallback TcpExtTCPSACKDiscard TcpExtTCPDSACKIgnoredNoUndo 2>/dev/null'
} > "$out/4-bulk.txt" 2>&1
[ "$(grep -c '^BULK-OK' "$out/4-bulk.txt")" = 4 ]; check $? "4 200 MB to the guest and back under setting 8, IPv4 and IPv6, without and with 1 % loss: data intact in all four"

echo "=== 5 conntrack"
{ set_kind 8; echo "# setting read before: $(rd)"
  echo "# on the guest: connection tracking with a rule that drops invalid packets, removed again after 3 minutes whatever happens"
  $T 'sudo systemd-run --quiet --on-active=180 nft delete table inet aodtest
sudo nft add table inet aodtest
sudo nft add chain inet aodtest in "{ type filter hook input priority 0; }"
sudo nft add chain inet aodtest out "{ type filter hook output priority 0; }"
sudo nft add rule inet aodtest in ct state invalid counter drop
sudo nft add rule inet aodtest in ct state established counter accept
sudo nft add rule inet aodtest out ct state invalid counter drop
sudo nft add rule inet aodtest out ct state established counter accept
lsmod | grep "^nf_conntrack "'
  head -c 20971520 "$tmp/big" > "$tmp/mid"; hm=$(sha256sum < "$tmp/mid" | cut -d' ' -f1)
  for a in $g4 $g6%$dev; do
    scp -q $SSHO "$tmp/mid" "ubuntu@[$a]:/tmp/aod-mid" 2>&1
    rm -f "$tmp/midback"; scp -q $SSHO "ubuntu@[$a]:/tmp/aod-mid" "$tmp/midback" 2>&1
    [ "$hm" = "$(sha256sum < "$tmp/midback" | cut -d' ' -f1)" ] && echo "CT-OK $a: 20 MB to the guest and back, data intact" || echo "CT-BAD $a"
  done
  $T 'sudo nft list table inet aodtest; sudo nft delete table inet aodtest; rm -f /tmp/aod-mid'
} > "$out/5-conntrack.txt" 2>&1
[ "$(grep -c '^CT-OK' "$out/5-conntrack.txt")" = 2 ]; check $? "5 with connection tracking and a drop rule for invalid packets in the guest, 20 MB to the guest and back over IPv4 and IPv6"
[ "$(grep -c 'ct state invalid counter packets 0 bytes 0 drop' "$out/5-conntrack.txt")" = 2 ]; check $? "5 connection tracking called no packet invalid"

echo "=== 6 netns"
{ $T 'sudo ip netns add c1 2>/dev/null
sudo ip link add mv1 link ens4 type macvlan mode bridge 2>/dev/null && sudo ip link set mv1 netns c1
sudo ip netns exec c1 ip link set lo up
sudo ip netns exec c1 ip addr replace 10.99.0.26/30 dev mv1
sudo ip netns exec c1 ip link set mv1 up
sudo test -s /run/sshd-c1.pid || sudo ip netns exec c1 /usr/sbin/sshd -o PidFile=/run/sshd-c1.pid
sleep 3; sudo ip netns exec c1 ip -br addr'
  sudo -n ip addr replace 10.99.0.25/30 dev $dev
  set_kind 0; $T 'sudo ip netns exec c1 sysctl -qw net.ipv4.tcp_emu_kind=8'
  rdn() { echo "host $($T 'sysctl -n net.ipv4.tcp_emu_kind'), c1 $($T 'sudo ip netns exec c1 sysctl -n net.ipv4.tcp_emu_kind')"; }
  echo "# settings read before the series: $(rdn)"
  echo "# command: iss-sample.sh $out/6-netns c1-set8 $dev 10.99.0.26 22 30; iss-sample.sh $out/6-netns host-set0 $dev $g4 22 30"
  ./iss-sample.sh "$out/6-netns" c1-set8 $dev 10.99.0.26 22 30
  ./iss-sample.sh "$out/6-netns" host-set0 $dev $g4 22 30
  echo "# settings read after the series: $(rdn)"
  python3 series-rate.py "$out/6-netns/c1-set8-fixed.csv" "$out/6-netns/host-set0-fixed.csv"
  echo "# TTL of one echo reply of each:"; ping -c1 -W2 10.99.0.26 | grep ttl; ping -c1 -W2 $g4 | grep ttl
} > "$out/6-netns.txt" 2>&1
clock_ok "$out/6-netns/c1-set8-fixed.csv"; check $? "6 namespace c1 set to 8: its numbers grow at 333,333 per second"
clock_ok "$out/6-netns/host-set0-fixed.csv"; [ $? != 0 ]; check $? "6 the host, left at 0 meanwhile, keeps the kernel's numbers"
grep -q '10.99.0.26.*ttl=128' "$out/6-netns.txt" && grep -q "$g4.*ttl=64" "$out/6-netns.txt"; check $? "6 echo reply TTL 128 from c1 and 64 from the host"

echo "=== 7 unload"
{ set_kind 8; echo "# settings: $(rd); c1 $($T 'sudo ip netns exec c1 sysctl -n net.ipv4.tcp_emu_kind')"
  echo "# a translated SSH connection is opened and left open:"
  ssh $SSHO ubuntu@$g4 'echo open; sleep 120' > "$tmp/open.txt" 2>&1 & osh=$!
  sleep 3; cat "$tmp/open.txt"
  set_kind 0
  echo "# c1 before unloading: tcp_timestamps $($T 'sudo ip netns exec c1 sysctl -n net.ipv4.tcp_timestamps'), tcp_ecn $($T 'sudo ip netns exec c1 sysctl -n net.ipv4.tcp_ecn')"
  echo "# command (guest): rmmod aod_linux; insmod aod_linux.ko, three times, then ip netns add/del"
  $T "cd ~/$D && for i in 1 2 3; do sudo rmmod aod_linux && echo unloaded \$i && sudo ip netns exec c1 sysctl net.ipv4.tcp_timestamps net.ipv4.tcp_ecn | tr '\n' ' ' && echo && sudo insmod aod_linux.ko && echo loaded \$i; done
sudo ip netns add aodtmp && sudo ip netns exec aodtmp sysctl -w net.ipv4.tcp_emu_kind=8 && sudo ip netns del aodtmp && echo namespace made, set and removed
sleep 2; lsmod | grep aod; sysctl net.ipv4.tcp_emu_kind"
  kill $osh 2>/dev/null; wait $osh 2>/dev/null
  echo "# after loading again, a new connection under setting 8:"
  set_kind 8; ssh $SSHO ubuntu@$g4 'echo ssh works after reload' 2>&1
  set_kind 0
} > "$out/7-unload.txt" 2>&1
[ "$(grep -c '^loaded [123]' "$out/7-unload.txt")" = 3 ] && grep -q 'namespace made, set and removed' "$out/7-unload.txt" && grep -q 'ssh works after reload' "$out/7-unload.txt"
check $? "7 unloaded and loaded three times with a translated connection open and c1 set to 8; a namespace made, set and removed; SSH works afterwards"
[ "$(grep -c 'net.ipv4.tcp_timestamps = 1 net.ipv4.tcp_ecn = 2' "$out/7-unload.txt")" = 3 ]; check $? "7 unloading put tcp_timestamps and tcp_ecn of c1 back"

# clean up: the namespace, its SSH server, the listener, the second address of the prober
$T 'sudo pkill -F /run/sshd-c1.pid; sudo rm -f /run/sshd-c1.pid; sudo ip netns del c1; kill $(cat /tmp/linux-closer.pid); rm -f /tmp/linux-closer.pid /tmp/linux-closer.py; true' >/dev/null 2>&1
sudo -n ip addr del 10.99.0.25/30 dev $dev 2>/dev/null
$T "sudo sysctl -w net.ipv4.tcp_emu_kind=$prev" >> "$out/environment.txt" 2>&1
after=$(oops)
{ echo "== kernel messages of the guest that name an error or the module: $before before the tests, $after after"
  $T 'sudo dmesg | tail -15'; echo "== serial console, last lines"; strings linux2-console.log | tail -3; } >> "$out/environment.txt" 2>&1
[ "$before" = "$after" ]; check $? "the guest's kernel log has no new error message ($before before, $after after)"
rm -rf "$tmp"; echo finished >> "$out/environment.txt"
echo; cat "$sum"
