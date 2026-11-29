#!/bin/sh
# Usage: hooktime.sh outdir [connections]
# Measures the time per call of the module's packet hooks with DTrace on the
# guest, for settings 0, 6, 7, 8 and 8 with emu_isn=1 ("8i"), over IPv4 and
# over IPv6, while the prober
# opens and resets TCP connections to the guest's discard port. The raw DTrace
# output of each condition is stored, with the command and the setting.
cd "$(dirname "$0")"
out=$1; n=${2:-40000}; mkdir -p "$out"
T=./ssh-target.sh
a6=fe80::5054:ff:fea0:d002
prev=$($T 'sysctl -n net.inet.tcp.emu_kind')
scp -q -i id_vm -P 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentityAgent=none -o IdentitiesOnly=yes hooktime.d root@127.0.0.1:/tmp/hooktime.d || exit 1
{ date -u; $T 'uname -r; sha256 /root/aod/aod.c /root/aod/aod.h /root/aod/aod.ko; kldstat | grep aod'
  echo "setting before the series: $prev"; echo "connections per condition: $n"; cat hooktime.d; } > "$out/environment.txt" 2>&1
$T 'pkill -F /tmp/inetd-hook.pid 2>/dev/null
  printf "discard stream tcp nowait root internal\ndiscard stream tcp6 nowait root internal\n" > /tmp/inetd-hook.conf
  inetd -R 0 -s 0 -c 0 -p /tmp/inetd-hook.pid /tmp/inetd-hook.conf; sleep 1'
for c in 0 6 7 8 8i; do
  k=${c%i}; isn=0; [ "$c" != "$k" ] && isn=1
  $T "sysctl -q net.inet.tcp.emu_kind=$k net.inet.tcp.emu_isn=$isn >/dev/null"
  for v in 4 6; do
    f="$out/kind$c-ipv$v.txt"
    { echo "# guest: dtrace -q -s /tmp/hooktime.d   prober: $n connections to port 9 over IPv$v"
      echo "# settings read before the run: emu_kind $($T 'sysctl -n net.inet.tcp.emu_kind'), emu_isn $($T 'sysctl -n net.inet.tcp.emu_isn')"; } > "$f"
    $T 'rm -f /tmp/hooktime.out; daemon -f -p /tmp/dtrace-hook.pid dtrace -q -s /tmp/hooktime.d -o /tmp/hooktime.out; sleep 4'
    if [ $v = 4 ]; then python3 conn.py $n > "$out/kind$c-ipv$v-conn.json" 2>&1
    else python3 conn6.py $n $a6 aodtap0 > "$out/kind$c-ipv$v-conn.json" 2>&1; fi
    $T 'pkill -INT -F /tmp/dtrace-hook.pid; sleep 3; cat /tmp/hooktime.out' >> "$f" 2>&1
  done
done
$T "pkill -F /tmp/inetd-hook.pid; sysctl net.inet.tcp.emu_isn=0 net.inet.tcp.emu_kind=$prev" >> "$out/environment.txt" 2>&1
echo finished >> "$out/environment.txt"
