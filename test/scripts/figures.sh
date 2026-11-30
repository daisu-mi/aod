#!/bin/sh
# Usage: figures.sh outdir
# Draws the four figures in the form of the 2002 thesis from the samples in
# outdir/iss and outdir/ipid: each personality against the real system it
# imitates, one panel each (fig2001.py). Initial sequence numbers: SYN|ACKs
# to SYNs from one source port. IP ID: ICMP echo replies.
cd "$(dirname "$0")"
out=${1:?usage: figures.sh outdir}; mkdir -p "$out/figures"
python3 fig2001.py "$out/figures/iss-linux.pdf" "TCP Initial Sequence Number" "d(Linux)=$out/iss/setting7-fixed.csv:isn" "RHEL 9.9=$out/iss/rhel-fixed.csv:isn"
python3 fig2001.py "$out/figures/iss-windows.pdf" "TCP Initial Sequence Number" "d(Windows)=$out/iss/setting8-fixed.csv:isn" "Windows 11=$out/iss/windows-fixed.csv:isn"
python3 fig2001.py "$out/figures/id-linux.pdf" "IP Identification Number" "d(Linux)=$out/ipid/setting7-ipid-echo.csv:ipid" "RHEL 9.9=$out/ipid/rhel-ipid-echo.csv:ipid"
python3 fig2001.py "$out/figures/id-windows.pdf" "IP Identification Number" "d(Windows)=$out/ipid/setting8-ipid-echo.csv:ipid" "Windows 11=$out/ipid/windows-ipid-echo.csv:ipid"
