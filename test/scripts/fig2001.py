#!/usr/bin/env python3
"""Figures in the form of the 2002 thesis: one panel, two series, the
personality ("d(Linux)", "d(Windows)") against the real system.

Usage: fig2001.py OUT.pdf "Y LABEL" "NAME1=file1.csv:column" "NAME2=file2.csv:column"
x: number of the measurement trial (the column "trial"); y: the named column.
A scatter plot: first series filled marks, second open marks, black.
Writes OUT.pdf and OUT.png.
"""
import csv, os, subprocess, sys
out, ylab, series = sys.argv[1], sys.argv[2], sys.argv[3:]
base = os.path.splitext(os.path.basename(out))[0]; d = os.path.dirname(out) or "."
styles = ["black, only marks, mark=*, mark size=1.3pt, mark options={fill=black, draw=none}",
          "black, only marks, mark=o, mark size=1.6pt, mark options={draw=black, line width=0.5pt}"]
tex = [r"\documentclass[border=4pt]{standalone}", r"\usepackage{pgfplots}", r"\pgfplotsset{compat=1.16}",
       r"\begin{document}", r"\begin{tikzpicture}",
       r"\begin{axis}[width=11cm, height=7.5cm, xmin=0, xmax=100, xlabel={Number of measurement trial},"
       r" ylabel={%s}, scaled y ticks=false, yticklabel style={/pgf/number format/sci, /pgf/number format/precision=1},"
       r" tick label style={font=\small}, label style={font=\small},"
       r" legend style={font=\small, at={(0.97,0.80)}, anchor=north east, legend cell align=right}]" % ylab]
names = []
for i, s in enumerate(series):
    name, rest = s.split("=", 1); f, col = rest.rsplit(":", 1)
    rows = list(csv.DictReader(open(f)))
    tex.append(r"\addplot[%s] coordinates {" % styles[i % 2] + " ".join("(%d,%d)" % (int(r["trial"]), int(r[col])) for r in rows) + "};")
    names.append(name)
tex += [r"\legend{%s}" % ", ".join(names), r"\end{axis}", r"\end{tikzpicture}", r"\end{document}"]
open(f"{d}/{base}.tex", "w").write("\n".join(tex) + "\n")
subprocess.run(["pdflatex", "-interaction=nonstopmode", "-halt-on-error", base + ".tex"], cwd=d, stdout=subprocess.DEVNULL, check=True)
subprocess.run(["pdftoppm", "-png", "-r", "110", "-singlefile", base + ".pdf", base], cwd=d, check=True)
for e in (".aux", ".log"):
    try: os.remove(f"{d}/{base}{e}")
    except OSError: pass
print(f"{d}/{base}.png")
