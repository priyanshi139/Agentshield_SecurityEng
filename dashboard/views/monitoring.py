import pandas as pd, streamlit as st
from dashboard.core import engine as E, theme as T
from dashboard.views.overview import df_events, decision_style

def render():
    T.title("Live Security Monitoring", "Tool-call stream with decision per call.", demo=True)
    T.note("<b>Not a live production feed.</b> Rows marked DEMO DATA are simulated. Rows marked BACKEND RUN come from the real AgentShield code, but only when you run something here. Nothing is intercepted from any external system.", warn=True)
    a, b, c = st.columns([1, 1, 4])
    if a.button("➕ Add 10 demo events", width="stretch"): E.generate_demo_traffic(10); st.rerun()
    if b.button("🗑 Clear my runs", width="stretch"): E.clear_live(); st.rerun()
    d = df_events().sort_values("ts", ascending=False)
    f = st.columns(5)
    role = f[0].multiselect("User role", sorted(d.role.unique()), default=sorted(d.role.unique()))
    tool = f[1].multiselect("Tool", sorted(d.tool.unique()), default=sorted(d.tool.unique()))
    dec = f[2].multiselect("Decision", ["ALLOWED", "BLOCKED", "APPROVAL REQUIRED"], default=["ALLOWED", "BLOCKED", "APPROVAL REQUIRED"])
    risk = f[3].multiselect("Risk", ["Low", "Medium", "High", "Critical"], default=["Low", "Medium", "High", "Critical"])
    q = f[4].text_input("Search", placeholder="reason, source, id…")
    m = d.role.isin(role) & d.tool.isin(tool) & d.decision.isin(dec) & d.risk.isin(risk)
    d = d[m]
    if q: d = d[d.apply(lambda r: q.lower() in " ".join(map(str, r.values)).lower(), axis=1)]
    st.caption(f"{len(d)} events shown")
    show = pd.DataFrame({"Timestamp": d.ts.dt.strftime("%Y-%m-%d %H:%M:%S"), "Request source": d.source, "User role": d.role, "Requested tool": d.tool,
                         "Risk level": d.risk, "Security decision": d.decision, "Stopped by": d.layer, "Why": d.reason, "Data": d.origin})
    st.dataframe(decision_style(show, "Security decision"), hide_index=True, width="stretch", height=520)
