#!/usr/bin/env python3
"""Plot the IP identification values recorded by ipid-sample.sh.

Usage: ipid-plot.py dir            (writes dir/ipid.tex, dir/ipid.pdf, dir/ipid.png)
One row per host, three columns: SYN|ACK from the open port, reset from the
closed port, ICMP echo reply. x: number of the trial; y: the IP ID observed
(0 to 65535 in every panel), as in the figures of the 2002 thesis.
One ink. Drawn with pgfplots (pdflatex); pdftoppm makes the PNG.
"""
import csv, os, subprocess, sys

d = sys.argv[1]
hosts = [("freebsd", "FreeBSD 15.1, module off"),
         ("rhel", "RHEL 9.9"), ("setting7", "Personality 7 (RHEL 9)"),
         ("setting6", "Personality 6 (Nmap's Linux entry)"),
         ("windows", "Windows 11 (build 22621)"), ("setting8", "Personality 8 (Windows 11)")]
cols = [("synack", "SYN$|$ACK from the open port"), ("rst", "reset from the closed port"),
        ("echo", "ICMP echo reply")]
hosts = [h for h in hosts if os.path.exists(f"{d}/{h[0]}-ipid-synack.csv")]
out = [r"\documentclass[border=4pt]{standalone}", r"\usepackage{pgfplots}",
       r"\usepgfplotslibrary{groupplots}", r"\pgfplotsset{compat=1.16}", r"\begin{document}",
       r"\begin{tikzpicture}", r"\begin{groupplot}[group style={group size=%d by %d, horizontal sep=10pt,"
       r" vertical sep=22pt, x descriptions at=edge bottom, y descriptions at=edge left}," % (len(cols), len(hosts)),
       r" width=5.6cm, height=3.4cm, xmin=0, xmax=101, ymin=-2000, ymax=67535,",
       r" ytick={0,20000,40000,60000}, scaled y ticks=false, yticklabels={0,20000,40000,60000},",
       r" ymajorgrids, grid style={black!12}, axis line style={black!45},",
       r" tick style={black!45}, tick label style={font=\scriptsize, black!70},",
       r" label style={font=\scriptsize}, title style={font=\scriptsize\bfseries, at={(0,1)}, anchor=south west, yshift=-2pt},",
       r" axis lines=left]"]
for r, (h, hname) in enumerate(hosts):
    for c, (s, sname) in enumerate(cols):
        rows = list(csv.DictReader(open(f"{d}/{h}-ipid-{s}.csv")))
        opts = ["title={%s}" % (hname if c == 0 else "")]
        if c == 0: opts.append("ylabel={IP ID}")
        if r == len(hosts) - 1: opts.append("xlabel={Number of measurement trial}")
        out.append(r"\nextgroupplot[%s]" % ", ".join(opts))
        pts = " ".join("(%d,%d)" % (int(v["trial"]), int(v["ipid"])) for v in rows) or "(0,-9999)"
        out.append(r"\addplot[black, only marks, mark=*, mark size=0.6pt, mark options={fill=black, draw=none}] coordinates {" + pts + "};")
out.append(r"\end{groupplot}")
for c, (s, sname) in enumerate(cols):
    out.append(r"\node[font=\scriptsize\itshape, anchor=south] at ([yshift=14pt]group c%dr1.north) {%s};" % (c + 1, sname))
out += [r"\end{tikzpicture}", r"\end{document}"]
open(f"{d}/ipid.tex", "w").write("\n".join(out) + "\n")
subprocess.run(["pdflatex", "-interaction=nonstopmode", "-halt-on-error", "ipid.tex"], cwd=d,
               stdout=subprocess.DEVNULL, check=True)
subprocess.run(["pdftoppm", "-png", "-r", "130", "-singlefile", "ipid.pdf", "ipid"], cwd=d, check=True)
for f in ("ipid.aux", "ipid.log"):
    try: os.remove(f"{d}/{f}")
    except OSError: pass
