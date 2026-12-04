#!/usr/bin/env python3
"""Render pqscan's text output as a terminal-style SVG for the README.

    ./pqscan cloudflare.com 2>/dev/null | python3 docs/screenshot.py > docs/summary.svg
"""
import html
import re
import sys

lines = sys.stdin.read().rstrip("\n").split("\n")
CW, LH, PAD, TOP = 8.4, 19, 22, 46  # char width, line height, padding, title bar
width = int(max(len(l) for l in lines) * CW + 2 * PAD)
height = int(TOP + len(lines) * LH + PAD)

COLORS = {"+": "#3fb950", "!": "#d29922", "x": "#f85149", "-": "#8b949e"}
VERDICTS = {"ready": "#3fb950", "upgradeable": "#d29922", "legacy": "#f85149", "unreachable": "#8b949e"}
PRIOS = {"[critical]": "#f85149", "[high]": "#f85149", "[medium]": "#d29922", "[low]": "#8b949e"}


def spans(line):
    """Colour marks, verdicts, priorities and headings; escape the rest."""
    e = html.escape
    m = re.match(r"^(  )([+!x-])(  .*)$", line)
    if m:  # a table row: colour the mark and the verdict word
        rest = e(m.group(3))
        for word, col in VERDICTS.items():
            rest = re.sub(rf"(\s){word}(\s)", rf'\1<tspan fill="{col}">{word}</tspan>\2', rest, count=1)
        return f'{m.group(1)}<tspan fill="{COLORS[m.group(2)]}" font-weight="bold">{m.group(2)}</tspan>{rest}'
    for p, col in PRIOS.items():
        if p in line:
            a, b = line.split(p, 1)
            return f'{e(a)}<tspan fill="{col}">{e(p)}</tspan>{e(b)}'
    if line.startswith("Risk: "):
        word, rest = line[6:].split(".", 1)
        col = {"CRITICAL": "#f85149", "HIGH": "#f85149", "MEDIUM": "#d29922"}.get(word, "#3fb950")
        return f'<tspan font-weight="bold">Risk: </tspan><tspan fill="{col}" font-weight="bold">{e(word)}</tspan>{e("." + rest)}'
    if line and not line.startswith(" ") and (line.endswith(":") or line in ("Servers", "Hosts", "Algorithms found", "Assets needing attention")
                                             or line.startswith("Post-quantum readiness")):
        return f'<tspan fill="#e6edf3" font-weight="bold">{e(line)}</tspan>'
    if line.startswith("Scanned "):
        return f'<tspan fill="#8b949e">{e(line)}</tspan>'
    return e(line)


out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="pqscan summary output">',
       '<style>text{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;font-size:14px;fill:#c9d1d9;white-space:pre}</style>',
       f'<rect width="{width}" height="{height}" rx="10" fill="#0d1117"/>',
       f'<rect width="{width}" height="32" rx="10" fill="#161b22"/><rect y="22" width="{width}" height="10" fill="#161b22"/>',
       '<circle cx="20" cy="16" r="6" fill="#ff5f56"/><circle cx="40" cy="16" r="6" fill="#ffbd2e"/><circle cx="60" cy="16" r="6" fill="#27c93f"/>',
       f'<text x="{width/2}" y="21" text-anchor="middle" style="fill:#8b949e;font-size:13px">$ pqscan cloudflare.com</text>']
for i, line in enumerate(lines):
    out.append(f'<text x="{PAD}" y="{TOP + i * LH + 14}" xml:space="preserve">{spans(line)}</text>')
out.append("</svg>")
print("\n".join(out))
