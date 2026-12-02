#!/bin/sh
# Usage: hooktime-linux.sh outdir [connections]
# hooktime.sh for the Linux module on the guest linux2: measures the time
# per call of the module's packet hooks, for settings 0, 6, 7, 8, over IPv4
# and over IPv6, while the prober opens and resets TCP connections to the
# guest's discard port (40000 per condition by default, as hooktime.sh).
# What stands in for what the FreeBSD guest has and Ubuntu has not:
#   DTrace (hooktime.d)       -> bpftrace with kprobe and kretprobe on the
#                                hook functions (hooktime-linux.bt)
#   discard service of inetd  -> linux-discard.c, built on the guest, port 9
# The raw bpftrace output of each condition is stored, with the command and
# the setting; summary.txt has the calls and the mean per hook.
cd "$(dirname "$0")"
out=${1:?usage: hooktime-linux.sh outdir [connections]}; n=${2:-40000}; mkdir -p "$out"
T=./ssh-linux2.sh; D=${AOD_LINUX_DIR:-aod-parity/linux}
g4=10.99.0.22; a6=fe80::5054:ff:fea0:d022
SO="-i id_vm -P 2224 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentityAgent=none -o IdentitiesOnly=yes"
prev=$($T 'sysctl -n net.ipv4.tcp_emu_kind') || { echo "the guest linux2 does not answer or the module is not loaded" >&2; exit 1; }
$T 'mkdir -p /tmp/aod-hook' && scp -q $SO hooktime-linux.bt linux-discard.c ubuntu@127.0.0.1:/tmp/aod-hook/ || exit 1
{ date -u; $T "uname -r; lsmod | grep aod; sudo bpftrace --version"
  echo "setting before the series: $prev"; echo "connections per condition: $n"; cat hooktime-linux.bt; } > "$out/environment.txt" 2>&1
$T "cd /tmp/aod-hook && gcc -O2 -Wall -o linux-discard linux-discard.c
  sudo sh -c 'test -f /tmp/aod-hook.pid && kill \$(cat /tmp/aod-hook.pid) 2>/dev/null; setsid /tmp/aod-hook/linux-discard 9 >/dev/null 2>&1 < /dev/null & echo \$! > /tmp/aod-hook.pid'
  sleep 1; ss -ltn | grep -q ':9 '" || { echo "the discard service did not start on the guest" >&2; exit 1; }
for c in 0 6 7 8; do
  k=$c
  $T "sudo sysctl -qw net.ipv4.tcp_emu_kind=$k >/dev/null"
  for v in 4 6; do
    f="$out/kind$c-ipv$v.txt"
    { echo "# guest: bpftrace -q /tmp/aod-hook/hooktime-linux.bt   prober: $n connections to port 9 over IPv$v"
      echo "# setting read before the run: emu_kind $($T 'sysctl -n net.ipv4.tcp_emu_kind')"; } > "$f"
    $T "sudo rm -f /tmp/aod-hook/out; sudo sh -c 'setsid bpftrace -q -o /tmp/aod-hook/out /tmp/aod-hook/hooktime-linux.bt >/dev/null 2>/tmp/aod-hook/err < /dev/null & echo \$! > /tmp/aod-hook/bt.pid'; sleep 4"
    if [ $v = 4 ]; then python3 conn4-any.py $n $g4 > "$out/kind$c-ipv$v-conn.json" 2>&1
    else python3 conn6.py $n $a6 aodtap3 > "$out/kind$c-ipv$v-conn.json" 2>&1; fi
    $T 'sudo sh -c "kill -INT \$(cat /tmp/aod-hook/bt.pid)"; sleep 3; sudo cat /tmp/aod-hook/out /tmp/aod-hook/err' >> "$f" 2>&1
  done
done
$T "sudo sh -c 'kill \$(cat /tmp/aod-hook.pid); rm -f /tmp/aod-hook.pid'; sudo rm -rf /tmp/aod-hook; sudo sysctl -w net.ipv4.tcp_emu_kind=$prev" >> "$out/environment.txt" 2>&1
{ echo "mean time per hook call in nanoseconds (calls), bpftrace kprobe to kretprobe; connections per second of the prober meanwhile"
  for c in 0 6 7 8; do for v in 4 6; do
    printf "setting %s IPv%s:" $c $v
    awk '/^calls/{m=1;next} /^mean_ns/{m=2;next} /^distribution_ns/{m=0} m==1&&/@calls\[/{gsub(/[@a-z_]*\[|\]:/,"");c[$1]=$2} m==2&&/@mean_ns\[/{gsub(/[@a-z_]*\[|\]:/,"");a[$1]=$2} END{for(h in a) printf " %s %s (%s)", h, a[h], c[h]}' "$out/kind$c-ipv$v.txt"
    printf "; %s\n" "$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['per_sec'], 'connections per second')" "$out/kind$c-ipv$v-conn.json" 2>&1 | tail -1)"
  done; done; } > "$out/summary.txt"
echo finished >> "$out/environment.txt"; cat "$out/summary.txt"
