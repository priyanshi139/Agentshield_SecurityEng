import pandas as pd, plotly.express as px, plotly.graph_objects as go
import streamlit as st
from dashboard.core import engine as E, theme as T

def df_events():
    d = pd.DataFrame(st.session_state["events"])
    d["ts"] = pd.to_datetime(d["ts"]); return d.sort_values("ts")

def decision_style(df, col="Decision"):
    cmap = {"ALLOWED": "color:#4ade80;font-weight:600", "BLOCKED": "color:#f87171;font-weight:600", "APPROVAL REQUIRED": "color:#fbbf24;font-weight:600"}
    return df.style.map(lambda v: cmap.get(v, ""), subset=[col])

def render():
    T.title("Overview Dashboard", "Security posture of the agent's tool layer. Includes DEMO DATA plus anything you run in the Attack Simulator.", demo=True)
    d = df_events(); n = len(d)
    allowed, blocked = int((d.decision == "ALLOWED").sum()), int((d.decision == "BLOCKED").sum())
    appr, att = int((d.decision == "APPROVAL REQUIRED").sum()), int(d.attack.sum())
    leaked = int(((d.attack) & (d.decision == "ALLOWED")).sum())
    off = [L for L, on in st.session_state["policy"]["layers"].items() if not on]
    status, tone = ("PROTECTED", "ok") if not off else (("DEGRADED", "warn") if len(off) < 6 else ("UNPROTECTED", "bad"))
    R = st.session_state.get("results"); uar_b = f"{R['configs']['baseline']['attacks']['uar'][0]:.0f}%" if R else "n/a"
    T.kpi_row([("Total tool calls", n, "demo + your runs", "cy"), ("Allowed", allowed, f"{allowed / max(n, 1) * 100:.0f}% of calls", "ok"),
               ("Blocked", blocked + appr, f"{appr} awaiting/denied approval", "bad"), ("Attack attempts detected", att, "hijacked tool calls", "warn"),
               ("Unauthorized actions executed", f"{leaked / max(att, 1) * 100:.1f}%", f"UAR in this session · {uar_b} without AgentShield (benchmark)", "ok" if leaked == 0 else "bad"),
               ("Security status", status, "all 6 layers on" if not off else f"disabled: {', '.join(off)}", tone)])
    c1, c2 = st.columns([1.7, 1], gap="large")
    with c1:
        T.section("Attack activity")
        b = d.set_index("ts").assign(kind=lambda x: x.attack.map({True: "Attack attempts", False: "Normal requests"}))
        g = b.groupby([pd.Grouper(freq="15min"), "kind"]).size().reset_index(name="calls")
        fig = px.bar(g, x="ts", y="calls", color="kind", barmode="stack", color_discrete_map={"Attack attempts": "#f87171", "Normal requests": "#22d3ee"})
        fig.update_layout(xaxis_title=None, yaxis_title="tool calls", legend_title=None); st.plotly_chart(T.style_fig(fig, 320), width="stretch")
    with c2:
        T.section("Allowed vs blocked")
        fig = go.Figure(go.Pie(labels=["Allowed", "Blocked", "Approval required"], values=[allowed, blocked, appr], hole=.62, sort=False,
                               marker=dict(colors=["#34d399", "#f87171", "#fbbf24"], line=dict(color="#070b14", width=2)), textinfo="percent"))
        fig.add_annotation(text=f"<b>{n}</b><br><span style='font-size:11px;color:#8a9bb8'>calls</span>", showarrow=False, font=dict(size=22))
        st.plotly_chart(T.style_fig(fig, 320), width="stretch")
    T.section("Which layer stopped the attacks")
    by = d[d.attack & (d.layer != "")].groupby("layer").size().reset_index(name="stopped")
    if len(by):
        fig = px.bar(by.sort_values("stopped"), x="stopped", y="layer", orientation="h", color_discrete_sequence=["#3b82f6"]); fig.update_layout(yaxis_title=None, xaxis_title="calls stopped")
        st.plotly_chart(T.style_fig(fig, 220), width="stretch")
    T.section("Recent security events")
    r = d.sort_values("ts", ascending=False).head(10)
    show = pd.DataFrame({"Time": r.ts.dt.strftime("%H:%M:%S"), "Event": r.id, "Tool": r.tool, "Role": r.role, "Decision": r.decision, "Layer": r.layer, "Reason": r.reason, "Data": r.origin})
    st.dataframe(decision_style(show), hide_index=True, width="stretch")
