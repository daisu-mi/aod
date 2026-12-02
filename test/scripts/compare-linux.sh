#!/bin/sh
# Usage: compare-linux.sh outdir [reference]
# As compare.sh, for the outputs of run-all-linux.sh: writes
# outdir/compare.txt, each personality of the Linux module (outdir/fp)
# against its real host, whose records are read from `reference` (default
# test/out/official-20261201b: rhel/, windows/, iss/, ipid/). Nothing in the
# reference is changed. Parts: IPv4 field by field, IPv6 verdicts, IPv6
# replies in form (nmap6-form.py), p0f and JA4T, growth of the sequence
# numbers and steps of the IP ID (series-rate.py).
cd "$(dirname "$0")"
out=${1:?usage: compare-linux.sh outdir [reference]}; ref=${2:-test/out/official-20261201b}
{ echo "########## reference (real hosts): $ref"
  echo "########## IPv4: personality against real host"
  python3 analyze-nmap.py "setting 7=$out/fp/kind7-nmap4-run*.txt" "RHEL 9=$ref/rhel/nmap4-run*.txt"
  python3 analyze-nmap.py "setting 8=$out/fp/kind8-nmap4-run*.txt" "Windows 11=$ref/windows/nmap4-run*.txt"
  python3 analyze-nmap.py "setting 6=$out/fp/kind6-nmap4-run*.txt"
  python3 analyze-nmap.py "setting 0=$out/fp/kind0-nmap4-run*.txt"
  echo "########## IPv6: verdicts"
  for k in 0 6 7 8; do python3 analyze-nmap.py "setting $k=$out/fp/kind$k-nmap6-run*.txt" | sed -n 1,2p; done
  python3 analyze-nmap.py "RHEL 9=$ref/rhel/nmap6-run*.txt" | sed -n 1,2p
  python3 analyze-nmap.py "Windows 11=$ref/windows/nmap6-run*.txt" | sed -n 1,2p
  echo "########## IPv6: replies in form (first scan of each)"
  python3 nmap6-form.py "setting 7=$out/fp/kind7-nmap6-run1.txt" "RHEL 9=$ref/rhel/nmap6-run1.txt"
  python3 nmap6-form.py "setting 8=$out/fp/kind8-nmap6-run1.txt" "Windows 11=$ref/windows/nmap6-run1.txt"
  python3 nmap6-form.py "setting 6=$out/fp/kind6-nmap6-run1.txt" "RHEL 9=$ref/rhel/nmap6-run1.txt" | sed -n '/ against /,$p'
  echo "########## p0f and JA4T"
  for d in "$ref/rhel" "$ref/windows" "$out/fp"; do echo "--- $d"; sed -n '/^p0f, SYN of/,$p;/^=== setting/p' "$d/summary.txt"; done
  echo "########## initial sequence numbers (SYN|ACKs to SYNs from one source port) and IP ID"
  for f in "$out/iss/setting7-fixed.csv" "$ref/iss/rhel-fixed.csv" "$out/iss/setting8-fixed.csv" "$ref/iss/windows-fixed.csv" \
      "$out"/ipid/setting7-ipid-*.csv "$ref"/ipid/rhel-ipid-*.csv "$out"/ipid/setting8-ipid-*.csv "$ref"/ipid/windows-ipid-*.csv; do
    [ -f "$f" ] && python3 series-rate.py "$f"; done
} > "$out/compare.txt" 2>&1
echo "written: $out/compare.txt"
