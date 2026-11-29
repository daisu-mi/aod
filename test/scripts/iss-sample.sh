#!/bin/sh
# Usage: iss-sample.sh outdir name interface address port [count]
# Records the initial sequence numbers a host puts on its SYN|ACKs:
#   series "ports":  `count` connections 100 ms apart, each from a new source port
#   series "fixed":  `count` SYNs from one source port (40000), one after another
# Output: outdir/name-ports.csv and outdir/name-fixed.csv with the columns
# trial, seconds since the first SYN|ACK, source port of the prober, number.
cd "$(dirname "$0")"
out=${1:?usage: iss-sample.sh outdir name interface address port [count]}
name=$2; dev=$3; ip=$4; port=$5; n=${6:-100}; mkdir -p "$out"
for series in ports fixed; do
  pcap="$out/$name-$series.pcap"
  sudo -n tcpdump -q -ni $dev -w "$pcap" "tcp and host $ip and port $port" 2>/dev/null & cap=$!
  sleep 1
  if [ $series = ports ]; then
    python3 - $ip $port $n <<'PY'
import socket, sys, time
for i in range(int(sys.argv[3])):
    s = socket.socket(); s.settimeout(2)
    try: s.connect((sys.argv[1], int(sys.argv[2])))
    except OSError: pass
    s.close(); time.sleep(0.1)
PY
  else
    i=0; while [ $i -lt $n ]; do
      sudo -n nmap -sS -n -Pn --max-retries 0 --source-port 40000 -p $port $ip >/dev/null 2>&1; i=$((i+1)); done
  fi
  sleep 1; sudo -n kill $cap 2>/dev/null; wait $cap 2>/dev/null; sudo -n chown $(id -u) "$pcap"
  { echo "trial,seconds,prober_port,isn"
    tshark -r - -Y 'tcp.flags.syn==1 && tcp.flags.ack==1' -o tcp.relative_sequence_numbers:FALSE \
      -T fields -E separator=, -e frame.time_relative -e tcp.dstport -e tcp.seq < "$pcap" 2>/dev/null |
      awk -F, 'NR==1{t0=$1} {printf "%d,%.6f,%s,%s\n", NR, $1-t0, $2, $3}'; } > "$out/$name-$series.csv"
done
wc -l "$out/$name-ports.csv" "$out/$name-fixed.csv"
