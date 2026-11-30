#!/bin/sh
# Usage: compare.sh outdir
# Writes outdir/compare.txt from the outputs of run-all.sh: each personality
# against its real host, field by field, the IPv6 verdicts, and the p0f and
# JA4T results.
cd "$(dirname "$0")"
out=${1:?usage: compare.sh outdir}
{ for isn in 0 1; do
    echo "########## emu_isn=$isn, IPv4: personality against real host"
    python3 analyze-nmap.py "setting 7=$out/fp-isn$isn/kind7-nmap4-run*.txt" "RHEL 9=$out/rhel/nmap4-run*.txt"
    python3 analyze-nmap.py "setting 8=$out/fp-isn$isn/kind8-nmap4-run*.txt" "Windows 11=$out/windows/nmap4-run*.txt"
    python3 analyze-nmap.py "setting 6=$out/fp-isn$isn/kind6-nmap4-run*.txt"
    python3 analyze-nmap.py "setting 0=$out/fp-isn$isn/kind0-nmap4-run*.txt"
    echo "########## emu_isn=$isn, IPv6: verdicts"
    for k in 0 6 7 8; do python3 analyze-nmap.py "setting $k=$out/fp-isn$isn/kind$k-nmap6-run*.txt" | sed -n 1,2p; done
  done
  python3 analyze-nmap.py "RHEL 9=$out/rhel/nmap6-run*.txt" | sed -n 1,2p
  python3 analyze-nmap.py "Windows 11=$out/windows/nmap6-run*.txt" | sed -n 1,2p
  echo "########## p0f and JA4T"
  for d in rhel windows fp-isn0 fp-isn1; do echo "--- $d"; sed -n '/^p0f, SYN of/,$p;/^=== setting/p' "$out/$d/summary.txt"; done
} > "$out/compare.txt" 2>&1
echo "written: $out/compare.txt"
