#!/bin/sh
# Usage: ipid-sample.sh outdir name interface address open-port closed-port [count]
# Records the IP identification field (IPv4) of three kinds of replies, `count`
# of each (default 100), 100 ms apart:
#   synack  SYN|ACK to a connection to the open port
#   rst     reset to a connection attempt to the closed port
#   echo    ICMP echo reply
# Output: outdir/name-ipid-{synack,rst,echo}.csv with the columns
# trial, seconds since the first reply of the series, IP ID.
cd "$(dirname "$0")"
out=${1:?usage: ipid-sample.sh outdir name interface address open-port closed-port [count]}
name=$2; dev=$3; ip=$4; op=$5; cp=$6; n=${7:-100}; mkdir -p "$out"
pcap="$out/$name-ipid.pcap"
sudo -n tcpdump -q -ni $dev -w "$pcap" "ip and host $ip" 2>/dev/null & cap=$!
sleep 1
python3 - $ip $op $cp $n <<'PY'
import socket, sys, time
ip, op, cp, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
for port in (op, cp):
    for i in range(n):
        s = socket.socket(); s.settimeout(2)
        try: s.connect((ip, port))
        except OSError: pass
        s.close(); time.sleep(0.1)
PY
sudo -n ping -q -c $n -i 0.1 $ip >/dev/null 2>&1
sleep 1; sudo -n kill $cap 2>/dev/null; wait $cap 2>/dev/null; sudo -n chown $(id -u) "$pcap"
ext() { # series filter
  { echo "trial,seconds,ipid"
    tshark -r - -Y "ip.src==$ip && $2" -T fields -E separator=, -e frame.time_relative -e ip.id < "$pcap" 2>/dev/null |
      awk -F, 'NR==1{t0=$1} {printf "%d,%.6f,%d\n", NR, $1-t0, strtonum($2)}'; } > "$out/$name-ipid-$1.csv"
}
ext synack "tcp.srcport==$op && tcp.flags.syn==1 && tcp.flags.ack==1"
ext rst "tcp.srcport==$cp && tcp.flags.reset==1"
ext echo "icmp.type==0"
wc -l "$out/$name-ipid-synack.csv" "$out/$name-ipid-rst.csv" "$out/$name-ipid-echo.csv"
