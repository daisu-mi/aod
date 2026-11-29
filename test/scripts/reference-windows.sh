#!/bin/sh
# Usage: reference-windows.sh outdir [scans]
# The same measurements as reference-ubuntu.sh, on the unmodified Windows 11
# reference guest (10.99.0.10 on aodtap2; port 135 open, 23 closed): Nmap OS
# detection over IPv4 and IPv6, and captures of handshakes read by p0f and
# ja4t-any.py. The guest has no remote shell, so its own connections are
# started by typing PowerShell commands into its Run dialog through the QEMU
# monitor (win-key.sh, win-type.py). The guest must be logged in with the
# desktop showing. Nothing is installed or changed on the guest.
# Order: (1) the guest opens connections to a closed port of the prober (its
# SYNs; its IPv6 address is read from them), (2) Nmap, (3) the prober opens
# connections to port 135 (the guest's SYN/ACKs).
cd "$(dirname "$0")"
out=${1:?usage: reference-windows.sh outdir [scans]}; n=${2:-100}; mkdir -p "$out"
dev=aodtap2; g4=10.99.0.10
p4=$(ip -4 -o addr show dev $dev | awk 'NR==1{sub(/\/.*/,"",$4);print $4}')
p6=$(ip -6 -o addr show dev $dev scope link | awk '{sub(/\/.*/,"",$4);print $4}')
{ echo "== date"; date -u
  echo "== tools"; nmap --version | head -1; sha256sum /usr/share/nmap/nmap-os-db; p0f 2>&1 | head -1
  echo "== guest: Windows 11 evaluation image; its build is on the desktop watermark (not read by this script)"; } > "$out/environment.txt" 2>&1

# (1) the guest's own connections; two commands, because the Run dialog takes at most 259 characters
cmd4="powershell -c \"1..10|%{try{(New-Object Net.Sockets.TcpClient).Connect('$p4',8099)}catch{}}\""
cmd6="powershell -c \"1..40|%{try{\$c=New-Object Net.Sockets.TcpClient([Net.Sockets.AddressFamily]::InterNetworkV6);\$c.Connect([Net.IPAddress]::Parse('$p6%'+\$_),8099)}catch{}}\""
sudo -n timeout 130 tcpdump -q -ni $dev -w "$out/guest-syn.pcap" tcp 2>/dev/null & cap=$!
sleep 1
for cmd in "$cmd4" "$cmd6"; do
  [ ${#cmd} -le 259 ] || { echo "command too long for the Run dialog: ${#cmd}" >&2; exit 1; }
  echo "typed into the guest's Run dialog: $cmd" >> "$out/environment.txt"
  ./win-key.sh meta_l-r; sleep 6; python3 win-type.py "$cmd"; ./win-key.sh ret; sleep 45
done
wait $cap; sudo -n chown $(id -u) "$out/guest-syn.pcap"
g6=${WIN6:-$(python3 ja4t-any.py "$out/guest-syn.pcap" | awk -v p="$p6" '$1 == "IPv6" && $3 == "JA4T" && $2 != p {print $2; exit}')}
[ -n "$g6" ] || { echo "the guest sent no IPv6 SYN (is the desktop showing?); pass WIN6=address to go on" >&2; exit 1; }
g6p=$(python3 -c "import ipaddress,sys; print(':'.join(format(int(x,16),'x') for x in ipaddress.ip_address(sys.argv[1]).exploded.split(':')))" $g6)
echo "== addresses: guest $g4 $g6; prober $p4 $p6 on $dev" >> "$out/environment.txt"

# (2) Nmap
i=1; while [ $i -le $n ]; do
  { echo "# command: nmap -O -d -n -Pn -p 135,23 --osscan-guess $g4"
    sudo -n nmap -O -d -n -Pn -p 135,23 --osscan-guess $g4; } > "$out/nmap4-run$i.txt" 2>&1
  { echo "# command: nmap -6 -O -d -n -Pn -p 135,23 --osscan-guess $g6%$dev"
    sudo -n nmap -6 -O -d -n -Pn -p 135,23 --osscan-guess $g6%$dev; } > "$out/nmap6-run$i.txt" 2>&1
  i=$((i+1)); done

# (3) the guest's SYN/ACKs
sudo -n timeout 20 tcpdump -q -ni $dev -w "$out/guest-synack.pcap" tcp 2>/dev/null & cap=$!
sleep 1
for j in 1 2 3 4 5 6 7 8 9 10; do
  python3 - $g4 $g6 $dev <<'PY' 2>/dev/null
import socket, sys
g4, g6, dev = sys.argv[1:4]
for fam, addr in ((socket.AF_INET, (g4, 135)), (socket.AF_INET6, (g6, 135, 0, socket.if_nametoindex(dev)))):
    s = socket.socket(fam); s.settimeout(3)
    try: s.connect(addr)
    except OSError: pass
    s.close()
PY
done
wait $cap; sudo -n chown $(id -u) "$out/guest-synack.pcap"

echo "# command: p0f -r guest-syn.pcap; p0f -r guest-synack.pcap   (captures: tcpdump -ni $dev tcp)" > "$out/p0f.txt"
for c in guest-syn guest-synack; do
  rm -f "$out/.p0f.log"; p0f -r "$out/$c.pcap" -o "$out/.p0f.log" >/dev/null 2>&1; cat "$out/.p0f.log" >> "$out/p0f.txt"; rm -f "$out/.p0f.log"
done
{ echo "# command: ja4t-any.py guest-syn.pcap; ja4t-any.py guest-synack.pcap"
  python3 ja4t-any.py "$out/guest-syn.pcap"; python3 ja4t-any.py "$out/guest-synack.pcap"; } > "$out/ja4t.txt" 2>&1
{ for v in 4 6; do echo "Nmap IPv$v ($n scans):"
    grep -h '^OS details\|^No exact OS matches\|^No OS matches\|^Aggressive OS guesses\|^Running (JUST GUESSING)\|^Too many' "$out"/nmap$v-run*.txt | cut -c1-110 | sort | uniq -c; done
  echo "p0f, SYN of the guest:"
  grep 'mod=syn|' "$out/p0f.txt" | grep "cli=$g4/\|cli=$g6p/" | sed 's/.*cli=\([^/]*\)\/[0-9]*|.*|subj=cli|\(.*\)/\1 \2/; s/|dist=[0-9]*//; s/|params=[a-z]*//' | sort | uniq -c
  echo "p0f, SYN/ACK of the guest:"
  grep 'mod=syn+ack|' "$out/p0f.txt" | grep "srv=$g4/\|srv=$g6p/" | sed 's/.*srv=\([^/]*\)\/[0-9]*|subj=srv|\(.*\)/\1 \2/; s/|dist=[0-9]*//; s/|params=[a-z]*//' | sort | uniq -c
  echo "JA4T strings (guest):"; grep " $g4 \| $g6 " "$out/ja4t.txt" | sort -u; } > "$out/summary.txt" 2>&1
echo finished >> "$out/environment.txt"; cat "$out/summary.txt"
