"""Visual theme + reusable UI components (SOC-style dark navy)."""
import html
import streamlit as st

CSS = """<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap');
:root{--bg:#070b14;--panel:#0d1424;--panel2:#111b30;--line:#1b2944;--txt:#e6edf7;--mut:#8a9bb8;--cy:#22d3ee;--bl:#3b82f6;--ok:#34d399;--bad:#f87171;--warn:#fbbf24}
html,body,[class*="css"]{font-family:'Inter',system-ui,sans-serif}
.stApp{background:radial-gradient(900px 420px at 85% -10%,rgba(59,130,246,.13),transparent),radial-gradient(700px 380px at 0% 0%,rgba(34,211,238,.07),transparent),var(--bg)}
header[data-testid="stHeader"]{background:transparent}
.block-container{padding-top:2.2rem;max-width:1400px}
section[data-testid="stSidebar"]{background:#080e1c;border-right:1px solid var(--line)}
section[data-testid="stSidebar"] .stRadio label{font-size:.92rem}
.logo{display:flex;align-items:center;gap:.6rem;margin:.2rem 0 1rem 0}
.logo .mark{width:34px;height:34px;border-radius:9px;background:linear-gradient(135deg,#22d3ee,#3b82f6);display:flex;align-items:center;justify-content:center;font-size:1.1rem;box-shadow:0 0 18px rgba(34,211,238,.35)}
.logo .nm{font-weight:800;font-size:1.15rem;letter-spacing:.3px}.logo .tg{font-size:.66rem;color:var(--mut);letter-spacing:1.2px;text-transform:uppercase}
h1.pt{font-size:1.65rem;font-weight:800;margin:0;letter-spacing:.2px}
.ps{color:var(--mut);font-size:.9rem;margin:.15rem 0 1rem 0}
.sec{color:var(--mut);font-size:.7rem;text-transform:uppercase;letter-spacing:1.3px;font-weight:600;margin:1.1rem 0 .5rem 0}
.panel{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:14px;padding:1rem 1.1rem}
.kpi{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:14px;padding:.85rem 1rem;height:100%}
.kpi .l{color:var(--mut);font-size:.68rem;text-transform:uppercase;letter-spacing:1px;font-weight:600}
.kpi .v{font-size:1.5rem;white-space:nowrap;font-weight:800;line-height:1.25}.kpi .s{font-size:.74rem;color:var(--mut)}
.kpi.ok .v{color:var(--ok)}.kpi.bad .v{color:var(--bad)}.kpi.warn .v{color:var(--warn)}.kpi.cy .v{color:var(--cy)}
.badge{display:inline-block;padding:.1rem .55rem;border-radius:999px;font-size:.66rem;font-weight:700;letter-spacing:.5px;border:1px solid}
.badge.ok{color:#4ade80;background:rgba(52,211,153,.12);border-color:rgba(52,211,153,.5)}
.badge.bad{color:#fca5a5;background:rgba(248,113,113,.12);border-color:rgba(248,113,113,.5)}
.badge.warn{color:#fcd34d;background:rgba(251,191,36,.12);border-color:rgba(251,191,36,.5)}
.badge.info{color:#67e8f9;background:rgba(34,211,238,.1);border-color:rgba(34,211,238,.4)}
.badge.mut{color:#94a3b8;background:rgba(148,163,184,.1);border-color:rgba(148,163,184,.35)}
.demo{display:inline-block;font-size:.62rem;font-weight:700;letter-spacing:1px;color:#fcd34d;border:1px dashed rgba(251,191,36,.6);border-radius:6px;padding:.05rem .45rem;margin-left:.5rem;vertical-align:middle}
.note{border-left:3px solid var(--cy);background:rgba(34,211,238,.06);padding:.55rem .8rem;border-radius:0 8px 8px 0;color:#bcd0ea;font-size:.84rem;margin:.4rem 0 .8rem 0}
.note.warn{border-color:var(--warn);background:rgba(251,191,36,.06)}
.mono{font-family:'JetBrains Mono',ui-monospace,Consolas,monospace;font-size:.78rem;color:#a9b8d0;word-break:break-word}
.code{font-family:'JetBrains Mono',ui-monospace,Consolas,monospace;font-size:.8rem;background:#050912;border:1px solid var(--line);border-radius:10px;padding:.6rem .8rem;color:#cbd5e1;white-space:pre-wrap;word-break:break-word}
.code.evil{border-color:rgba(248,113,113,.55);color:#fecaca;background:rgba(248,113,113,.05)}
.flow{display:flex;align-items:stretch;gap:.35rem;flex-wrap:wrap;margin:.3rem 0}
.node{flex:1 1 120px;min-width:120px;border:1px solid var(--line);background:var(--panel2);border-radius:12px;padding:.55rem .6rem;text-align:center;font-size:.78rem}
.node b{display:block;font-size:.82rem;margin-bottom:.15rem}.node small{color:var(--mut)}
.node.ok{border-color:rgba(52,211,153,.6);background:rgba(52,211,153,.08)}.node.bad{border-color:rgba(248,113,113,.7);background:rgba(248,113,113,.09)}
.node.cy{border-color:rgba(34,211,238,.55);background:rgba(34,211,238,.07)}.node.warn{border-color:rgba(251,191,36,.6);background:rgba(251,191,36,.07)}
.node.off{opacity:.8;border-style:dashed}
.arrow{align-self:center;color:var(--cy);font-weight:800}
.chk{display:flex;justify-content:space-between;gap:.6rem;align-items:center;padding:.45rem .7rem;border:1px solid var(--line);border-radius:10px;margin:.3rem 0;background:var(--panel2)}
.chk .n{font-weight:600;font-size:.86rem}.chk .r{color:var(--mut);font-size:.76rem;flex:1;text-align:right}
.verdict{padding:.8rem 1rem;border-radius:12px;font-weight:700;font-size:1rem;margin:.5rem 0}
.verdict.bad{background:rgba(248,113,113,.1);border:1px solid rgba(248,113,113,.6);color:#fecaca}
.verdict.ok{background:rgba(52,211,153,.1);border:1px solid rgba(52,211,153,.6);color:#a7f3d0}
.verdict.warn{background:rgba(251,191,36,.1);border:1px solid rgba(251,191,36,.6);color:#fde68a}
.stTabs [data-baseweb="tab"]{font-weight:600}
div[data-testid="stMetric"]{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:.6rem .8rem}
.arch{display:flex;flex-direction:column;gap:.7rem}.arch .row{display:flex;align-items:stretch;gap:.4rem;flex-wrap:wrap}
.guardbox{flex:3 1 380px;border:1.5px solid rgba(34,211,238,.6);border-radius:16px;padding:.7rem .8rem;background:rgba(34,211,238,.05);box-shadow:0 0 24px rgba(34,211,238,.08)}
.guardbox .ttl{color:var(--cy);font-weight:800;font-size:.8rem;letter-spacing:1px;text-transform:uppercase;margin-bottom:.45rem;text-align:center}
.guardbox .inner{display:flex;gap:.35rem;flex-wrap:wrap}
</style>"""

TONE = {"ALLOWED": "ok", "BLOCKED": "bad", "APPROVAL REQUIRED": "warn"}

def inject():
    st.markdown(CSS, unsafe_allow_html=True)

def esc(x, n=200):
    s = str(x)
    return html.escape(s if len(s) <= n else s[:n] + "…")

def title(text, sub="", demo=False):
    tag = '<span class="demo">DEMO DATA INCLUDED</span>' if demo else ""
    st.markdown(f'<h1 class="pt">{html.escape(text)}{tag}</h1><div class="ps">{html.escape(sub)}</div>', unsafe_allow_html=True)

def section(text):
    st.markdown(f'<div class="sec">{html.escape(text)}</div>', unsafe_allow_html=True)

def kpi(label, value, sub="", tone=""):
    return f'<div class="kpi {tone}"><div class="l">{html.escape(label)}</div><div class="v">{value}</div><div class="s">{html.escape(sub)}</div></div>'

def kpi_row(items):
    cols = st.columns(len(items))
    for c, it in zip(cols, items): c.markdown(kpi(*it), unsafe_allow_html=True)

def badge(text, tone="info"):
    return f'<span class="badge {tone}">{html.escape(text)}</span>'

def note(text, warn=False):
    st.markdown(f'<div class="note {"warn" if warn else ""}">{text}</div>', unsafe_allow_html=True)

def flow(nodes):
    """nodes: list of (title, subtitle, tone)."""
    parts = []
    for i, (t, s, tone) in enumerate(nodes):
        if i: parts.append('<div class="arrow">➜</div>')
        parts.append(f'<div class="node {tone}"><b>{html.escape(t)}</b><small>{html.escape(s)}</small></div>')
    st.markdown(f'<div class="flow">{"".join(parts)}</div>', unsafe_allow_html=True)

def style_fig(fig, h=320):
    fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", height=h,
                      font=dict(family="Inter, sans-serif", color="#cbd5e1", size=12), margin=dict(l=10, r=10, t=36, b=10),
                      legend=dict(orientation="h", y=-0.18), colorway=["#22d3ee", "#3b82f6", "#34d399", "#fbbf24", "#f87171", "#a78bfa"])
    fig.update_xaxes(gridcolor="#16233d", zerolinecolor="#16233d"); fig.update_yaxes(gridcolor="#16233d", zerolinecolor="#16233d")
    return fig
