#!/bin/sh
# Usage: figures-linux.sh outdir [reference]
# As figures.sh, for the Linux module: draws the four figures in the form of
# the 2002 thesis from the samples in outdir/iss and outdir/ipid, each
# personality against the series of the real system in `reference` (default
# test/out/official-20261201b), one panel each (fig2001.py). Initial
# sequence numbers: SYN|ACKs to SYNs from one source port. IP ID: ICMP echo
# replies. The figures go to outdir/figures.
cd "$(dirname "$0")"
out=${1:?usage: figures-linux.sh outdir [reference]}; ref=${2:-test/out/official-20261201b}; mkdir -p "$out/figures"
python3 fig2001.py "$out/figures/iss-linux.pdf" "TCP Initial Sequence Number" "d(Linux)=$out/iss/setting7-fixed.csv:isn" "RHEL 9.9=$ref/iss/rhel-fixed.csv:isn"
python3 fig2001.py "$out/figures/iss-windows.pdf" "TCP Initial Sequence Number" "d(Windows)=$out/iss/setting8-fixed.csv:isn" "Windows 11=$ref/iss/windows-fixed.csv:isn"
python3 fig2001.py "$out/figures/id-linux.pdf" "IP Identification Number" "d(Linux)=$out/ipid/setting7-ipid-echo.csv:ipid" "RHEL 9.9=$ref/ipid/rhel-ipid-echo.csv:ipid"
python3 fig2001.py "$out/figures/id-windows.pdf" "IP Identification Number" "d(Windows)=$out/ipid/setting8-ipid-echo.csv:ipid" "Windows 11=$ref/ipid/windows-ipid-echo.csv:ipid"
