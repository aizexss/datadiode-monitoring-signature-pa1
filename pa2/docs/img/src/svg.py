"""Tiny SVG helpers shared by the figure generators."""
o = []
G = "#1b9e77"; R = "#c62828"; B = "#2a5d8f"; Y = "#9a7b00"


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def start(w, h):
    o.clear()
    o.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" font-family="Helvetica, Arial, sans-serif">')
    o.append('<defs>' + "".join(
        f'<marker id="{k}" markerWidth="10" markerHeight="8" refX="9" refY="4" orient="auto"><path d="M0,0 L10,4 L0,8 z" fill="{c}"/></marker>'
        for k, c in (("a", "#333"), ("g", G), ("r", R), ("b", B))) + '</defs>')
    o.append(f'<rect width="{w}" height="{h}" fill="#fff"/>')


def t(x, y, s, size=11, anchor="start", fill="#222", weight="normal", style="normal", family=None):
    f = f' font-family="{family}"' if family else ""
    o.append(f'<text x="{x}" y="{y}" font-size="{size}" text-anchor="{anchor}" fill="{fill}" font-weight="{weight}" font-style="{style}"{f}>{esc(s)}</text>')


def rect(x, y, w, h, stroke="#333", fill="#fff", dash=False, rx=8, sw=1.5):
    d = ' stroke-dasharray="6,4"' if dash else ""
    o.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')


def line(x1, y1, x2, y2, color="#333", dash=False, mk="a", sw=1.6):
    d = ' stroke-dasharray="6,4"' if dash else ""
    m = f' marker-end="url(#{mk})"' if mk else ""
    o.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{sw}"{d}{m}/>')


def path(d, color="#333", dash=False, mk="a", sw=1.6):
    dd = ' stroke-dasharray="6,4"' if dash else ""
    m = f' marker-end="url(#{mk})"' if mk else ""
    o.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{sw}"{dd}{m}/>')


def save(p):
    o.append("</svg>")
    open(p, "w", encoding="utf-8").write("\n".join(o))
