#!/usr/bin/env python3
"""Plot the initial sequence numbers recorded by iss-sample.sh.

Usage: iss-plot.py dir            (writes dir/iss.tex, dir/iss.pdf, dir/iss.png)
One row per host, two columns: connections from a new source port each time,
and SYNs from one fixed source port. The x axis is the number of the trial, the
y axis the number observed, as in the figures of the 2002 thesis. Every panel
has the same y scale (0 to 2^32). One ink, so the figure prints in black.
Drawn with pgfplots (pdflatex); pdftoppm makes the PNG.
"""
import csv, os, subprocess, sys

d = sys.argv[1]
hosts = [("freebsd", "FreeBSD 15.1, module off"),
         ("rhel", "RHEL 9.9 (Linux 5.14)"),
         ("ubuntu", "Ubuntu 26.04.1 (Linux 7.0)"),
         ("windows", "Windows 11 (build 22621)"),
         ("shaped", r"FreeBSD 15.1, module with \texttt{emu\_isn=1}")]
cols = [("ports", "a new source port for every connection"),
        ("fixed", "the same source port every time")]
hosts = [h for h in hosts if os.path.exists(f"{d}/{h[0]}-ports.csv")]
out = [r"\documentclass[border=4pt]{standalone}", r"\usepackage{pgfplots}",
       r"\usepgfplotslibrary{groupplots}", r"\pgfplotsset{compat=1.16}", r"\begin{document}",
       r"\begin{tikzpicture}", r"\begin{groupplot}[group style={group size=%d by %d, horizontal sep=10pt,"
       r" vertical sep=24pt, x descriptions at=edge bottom, y descriptions at=edge left}," % (len(cols), len(hosts)),
       r" width=7.2cm, height=4.1cm, xmin=0, xmax=101, ymin=0, ymax=4.294967296,",
       r" ytick={0,1,2,3,4}, ymajorgrids, grid style={black!12}, axis line style={black!45},",
       r" tick style={black!45}, tick label style={font=\scriptsize, black!70},",
       r" label style={font=\scriptsize}, title style={font=\scriptsize\bfseries, at={(0,1)}, anchor=south west, yshift=-2pt},",
       r" axis lines=left]"]
for r, (h, hname) in enumerate(hosts):
    for c, (s, sname) in enumerate(cols):
        rows = list(csv.DictReader(open(f"{d}/{h}-{s}.csv")))
        opts = ["title={%s%s}" % (hname, "" if c == 0 else "")]
        if c == 1: opts = ["title={}"]
        if c == 0: opts.append(r"ylabel={ISN ($\times 10^9$)}")
        if r == len(hosts) - 1: opts.append("xlabel={Number of measurement trial}")
        out.append(r"\nextgroupplot[%s]" % ", ".join(opts))
        out.append(r"\addplot[black, only marks, mark=*, mark size=0.7pt, mark options={fill=black, draw=none}] coordinates {" + " ".join(
            "(%d,%.6f)" % (int(v["trial"]), int(v["isn"]) / 1e9) for v in rows) + "};")
out.append(r"\end{groupplot}")
for c, (s, sname) in enumerate(cols):
    out.append(r"\node[font=\scriptsize\itshape, anchor=south] at ([yshift=16pt]group c%dr1.north) {%s};" % (c + 1, sname))
out += [r"\end{tikzpicture}", r"\end{document}"]
open(f"{d}/iss.tex", "w").write("\n".join(out) + "\n")
subprocess.run(["pdflatex", "-interaction=nonstopmode", "-halt-on-error", "iss.tex"], cwd=d,
               stdout=subprocess.DEVNULL, check=True)
subprocess.run(["pdftoppm", "-png", "-r", "130", "-singlefile", "iss.pdf", "iss"], cwd=d, check=True)
for f in ("iss.aux", "iss.log"):
    try: os.remove(f"{d}/{f}")
    except OSError: pass
