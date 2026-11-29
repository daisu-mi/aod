#!/bin/sh
# Usage: reference-rhel.sh outdir [scans]
# The same measurements as fingerprint.sh, on the unmodified RHEL 9 reference
# guest (10.99.0.30 on aodtap4): Nmap OS detection over IPv4 and IPv6, and one
# capture of handshakes (three connections from the prober to port 22, three
# attempts from the guest to a closed port of the prober) read by p0f and
# ja4t-any.py. Nothing is changed on the guest; it only opens connections from bash.
cd "$(dirname "$0")"
out=${1:?usage: reference-rhel.sh outdir [scans]}; n=${2:-1}; mkdir -p "$out"
T=./ssh-rhel.sh; dev=aodtap4; gdev=eth1; g4=10.99.0.30
g6=$($T "ip -6 -o addr show dev $gdev scope link" | awk '{sub(/\/.*/,"",$4);print $4}') || exit 1
p4=$(ip -4 -o addr show dev $dev | awk 'NR==1{sub(/\/.*/,"",$4);print $4}')
p6=$(ip -6 -o addr show dev $dev scope link | awk '{sub(/\/.*/,"",$4);print $4}')
g6p=$(python3 -c "import ipaddress,sys; print(':'.join(format(int(x,16),'x') for x in ipaddress.ip_address(sys.argv[1]).exploded.split(':')))" $g6)
{ echo "== date"; date -u
  echo "== tools"; nmap --version | head -1; sha256sum /usr/share/nmap/nmap-os-db; p0f 2>&1 | head -1
  echo "== guest"; $T 'uname -r; cat /etc/redhat-release; lsmod | grep -c aod_linux; sysctl net.ipv4.tcp_timestamps net.ipv4.tcp_ecn net.ipv4.tcp_window_scaling; free -m | sed -n 2p'
  echo "== addresses"; echo "guest $g4 $g6; prober $p4 $p6 on $dev"; } > "$out/environment.txt" 2>&1
i=1; while [ $i -le $n ]; do
  { echo "# command: nmap -O -d -n -Pn -p 22,23 --osscan-guess $g4"
    sudo -n nmap -O -d -n -Pn -p 22,23 --osscan-guess $g4; } > "$out/nmap4-run$i.txt" 2>&1
  { echo "# command: nmap -6 -O -d -n -Pn -p 22,23 --osscan-guess $g6%$dev"
    sudo -n nmap -6 -O -d -n -Pn -p 22,23 --osscan-guess $g6%$dev; } > "$out/nmap6-run$i.txt" 2>&1
  i=$((i+1)); done
pcap="$out/handshakes.pcap"
sudo -n timeout 20 tcpdump -q -ni $dev -w "$pcap" tcp 2>/dev/null & cap=$!
sleep 1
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
$T "for j in 1 2 3; do timeout 3 bash -c \"exec 3<>/dev/tcp/$p4/8099\"; timeout 3 bash -c \"exec 3<>/dev/tcp/$p6%$gdev/8099\"; done 2>/dev/null; true"
wait $cap; sudo -n chown $(id -u) "$pcap"
echo "# command: p0f -r handshakes.pcap   (capture: tcpdump -ni $dev tcp, 20 s)" > "$out/p0f.txt"
rm -f "$out/.p0f.log"; p0f -r "$pcap" -o "$out/.p0f.log" >/dev/null 2>&1; cat "$out/.p0f.log" >> "$out/p0f.txt"; rm -f "$out/.p0f.log"
{ echo "# command: ja4t-any.py handshakes.pcap"; python3 ja4t-any.py "$pcap"; } > "$out/ja4t.txt" 2>&1
{ for v in 4 6; do echo "Nmap IPv$v ($n scans):"
    grep -h '^OS details\|^No exact OS matches\|^No OS matches\|^Aggressive OS guesses\|^Running (JUST GUESSING)\|^Too many' "$out"/nmap$v-run*.txt | cut -c1-110 | sort | uniq -c; done
  echo "p0f, SYN of the guest:"
  grep 'mod=syn|' "$out/p0f.txt" | grep "cli=$g4/\|cli=$g6p/" | sed 's/.*cli=\([^/]*\)\/[0-9]*|.*|subj=cli|\(.*\)/\1 \2/; s/|dist=[0-9]*//; s/|params=[a-z]*//' | sort | uniq -c
  echo "p0f, SYN/ACK of the guest:"
  grep 'mod=syn+ack|' "$out/p0f.txt" | grep "srv=$g4/\|srv=$g6p/" | sed 's/.*srv=\([^/]*\)\/[0-9]*|subj=srv|\(.*\)/\1 \2/; s/|dist=[0-9]*//; s/|params=[a-z]*//' | sort | uniq -c
  echo "JA4T strings (guest):"; grep " $g4 \| $g6 " "$out/ja4t.txt"; } > "$out/summary.txt" 2>&1
echo finished >> "$out/environment.txt"; cat "$out/summary.txt"
