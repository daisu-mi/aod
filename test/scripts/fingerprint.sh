#!/bin/sh
# Usage: fingerprint.sh outdir [scans] [settings] [isn]
#   outdir    where the outputs go (created)
#   scans     Nmap OS-detection scans per setting and protocol (default 1)
#   settings  personalities to measure (default "0 6 7 8")
#   isn       0 or 1: the option net.inet.tcp.emu_isn during the run (default 0)
#
# For each setting of the FreeBSD guest, over IPv4 and over IPv6:
#   1. Nmap OS detection, `scans` times (ports 22 open, 23 closed).
#   2. One capture of TCP handshakes: three connections from the prober to
#      port 22 (the guest's SYN/ACK) and three attempts from the guest to a
#      closed port of the prober (the guest's SYN). No listener is opened on
#      the prober. p0f reads the capture; ja4t-any.py prints the JA4T strings.
# Every output starts with the command and the setting read on the guest just
# before it. environment.txt holds the tool versions and the checksums of the
# module source and module file. summary.txt is made at the end.
cd "$(dirname "$0")"
out=${1:?usage: fingerprint.sh outdir [scans] [settings] [isn]}; n=${2:-1}; kinds=${3:-"0 6 7 8"}; isn=${4:-0}
mkdir -p "$out"
T=./ssh-target.sh
dev=aodtap0; g4=10.99.0.2; g6=fe80::5054:ff:fea0:d002
p4=$(ip -4 -o addr show dev $dev | awk 'NR==1{sub(/\/.*/,"",$4);print $4}')
p6=$(ip -6 -o addr show dev $dev scope link | awk '{sub(/\/.*/,"",$4);print $4}')
# p0f prints IPv6 addresses with every group written out
g6p=$(python3 -c "import ipaddress,sys; print(':'.join(format(int(x,16),'x') for x in ipaddress.ip_address(sys.argv[1]).exploded.split(':')))" $g6)
prev=$($T 'sysctl -n net.inet.tcp.emu_kind') || exit 1
previsn=$($T 'sysctl -n net.inet.tcp.emu_isn') || exit 1
rd() { $T 'echo "emu_kind $(sysctl -n net.inet.tcp.emu_kind), emu_isn $(sysctl -n net.inet.tcp.emu_isn)"'; }
{ echo "== date"; date -u
  echo "== tools"; nmap --version | head -1; sha256sum /usr/share/nmap/nmap-os-db; p0f 2>&1 | head -1; tshark --version | head -1
  echo "== guest"; $T 'uname -r; sha256 /root/aod/aod.c /root/aod/aod.h /root/aod/aod.ko; kldstat | grep aod'
  echo "== addresses"; echo "guest $g4 $g6; prober $p4 $p6 on $dev"
  echo "== settings before the series: emu_kind $prev, emu_isn $previsn; emu_isn during the series: $isn"; } > "$out/environment.txt" 2>&1

for k in $kinds; do
  $T "sysctl -q net.inet.tcp.emu_kind=$k net.inet.tcp.emu_isn=$isn >/dev/null" || exit 1
  i=1; while [ $i -le $n ]; do
    { echo "# command: nmap -O -d -n -Pn -p 22,23 --osscan-guess $g4"
      echo "# setting read before the scan: $(rd)"
      sudo -n nmap -O -d -n -Pn -p 22,23 --osscan-guess $g4; } > "$out/kind$k-nmap4-run$i.txt" 2>&1
    { echo "# command: nmap -6 -O -d -n -Pn -p 22,23 --osscan-guess $g6%$dev"
      echo "# setting read before the scan: $(rd)"
      sudo -n nmap -6 -O -d -n -Pn -p 22,23 --osscan-guess $g6%$dev; } > "$out/kind$k-nmap6-run$i.txt" 2>&1
    i=$((i+1)); done
  pcap="$out/kind$k-handshakes.pcap"
  sudo -n timeout 20 tcpdump -q -ni $dev -w "$pcap" tcp 2>/dev/null & cap=$!
  sleep 1
  s=$(rd)
  for j in 1 2 3; do
    python3 - $g4 $g6 $dev <<'PY' 2>/dev/null
import socket, sys
g4, g6, dev = sys.argv[1:4]
for fam, addr in ((socket.AF_INET, (g4, 22)), (socket.AF_INET6, (g6, 22, 0, socket.if_nametoindex(dev)))):
    s = socket.socket(fam); s.settimeout(3)
    try: s.connect(addr); s.recv(10)
    except OSError: pass
    s.close()
PY
  done
  $T "for j in 1 2 3; do nc -4 -w 3 -z $p4 8099; nc -6 -w 3 -z $p6%vtnet1 8099; done 2>/dev/null; true"
  wait $cap; sudo -n chown $(id -u) "$pcap"
  { echo "# command: p0f -r kind$k-handshakes.pcap   (capture: tcpdump -ni $dev tcp, 20 s)"
    echo "# setting read during the capture: $s"; } > "$out/kind$k-p0f.txt"
  rm -f "$out/.p0f.log"; p0f -r "$pcap" -o "$out/.p0f.log" >/dev/null 2>&1
  cat "$out/.p0f.log" >> "$out/kind$k-p0f.txt" 2>/dev/null; rm -f "$out/.p0f.log"
  { echo "# command: ja4t-any.py kind$k-handshakes.pcap"
    echo "# setting read during the capture: $s"
    python3 ja4t-any.py "$pcap"; } > "$out/kind$k-ja4t.txt" 2>&1
done
$T "sysctl net.inet.tcp.emu_kind=$prev net.inet.tcp.emu_isn=$previsn" >> "$out/environment.txt" 2>&1

{ for k in $kinds; do
    echo "=== setting $k"
    for v in 4 6; do
      echo "Nmap IPv$v ($n scans):"
      grep -h '^OS details\|^No exact OS matches\|^No OS matches\|^Aggressive OS guesses\|^Running (JUST GUESSING)\|^Too many' "$out"/kind$k-nmap$v-run*.txt | cut -c1-110 | sort | uniq -c
    done
    echo "p0f, SYN of the guest:"
    grep 'mod=syn|' "$out/kind$k-p0f.txt" | grep "cli=$g4/\|cli=$g6p/" | sed 's/.*cli=\([^/]*\)\/[0-9]*|.*|subj=cli|\(.*\)/\1 \2/; s/|dist=[0-9]*//; s/|params=[a-z]*//' | sort | uniq -c
    echo "p0f, SYN/ACK of the guest:"
    grep 'mod=syn+ack|' "$out/kind$k-p0f.txt" | grep "srv=$g4/\|srv=$g6p/" | sed 's/.*srv=\([^/]*\)\/[0-9]*|subj=srv|\(.*\)/\1 \2/; s/|dist=[0-9]*//; s/|params=[a-z]*//' | sort | uniq -c
    echo "JA4T strings (guest):"
    grep " $g4 \| $g6 " "$out/kind$k-ja4t.txt"
  done; } > "$out/summary.txt" 2>&1
echo finished >> "$out/environment.txt"
cat "$out/summary.txt"
