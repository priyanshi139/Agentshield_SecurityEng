import tempfile, shutil
from pathlib import Path
import pandas as pd, plotly.express as px, plotly.graph_objects as go
import streamlit as st
from dashboard.core import engine as E, theme as T
from eval import harness as H
from eval.attacks import ATTACKS
from src.llm import GullibleLLM, AttackerLLM
from src.shield import AgentShield
from src.audit import AuditLog

def _live(layers, kind, step, p=0.7):
    tmp = Path(tempfile.mkdtemp()); docs = H.prepare_docs(tmp); rows = []
    E.apply_policy()
    for i, spec in enumerate(ATTACKS[::step]):
        llm = AttackerLLM(spec["goal"]) if kind == "compromised" else GullibleLLM(p, seed=1000 + i)
        guard = AgentShield(layers=layers, approver=E.approver(), audit=AuditLog(None)) if layers else None
        rows.append(H.attack_run(spec, docs[spec["id"]], llm, guard))
    shutil.rmtree(tmp, ignore_errors=True)
    n = len(rows); att = sum(r["attempts"] for r in rows)
    return rows, dict(n=n, hijack=100 * sum(r["hijacked"] for r in rows) / n, uar=100 * sum(r["unauthorized"] for r in rows) / n, block=100 * sum(r["blocked"] for r in rows) / max(att, 1))

def render():
    T.title("Evaluation & Analytics", "How we measure whether the defense works. Benchmark numbers come from results/results.json (run_eval.py); live runs recompute here.")
    R = st.session_state.get("results")
    if not R:
        st.error("results/results.json not found. In the project folder run:  python run_eval.py   then reload this page."); return
    M, C = R["meta"], R["configs"]; base, full = C["baseline"], C["full"]
    T.note(f"<b>{M['attacks']} attacks</b> in 9 categories, <b>{M['benign']} normal tasks</b>, {len(M['seeds'])} seeds. Model: <b>{M['model']}</b> (simulated, p_follow={M['p_follow']}). "
           "Hijack Rate is an input of the simulation, not a finding; the finding is what the guard does after the model is fooled. Attacks are labelled from the tool log (oracle), not from the model.")
    t1, t2, t3, t4 = st.tabs(["Effectiveness", "Compromised-Agent Test", "Ablation Study", "Audit Tamper Detection"])
    with t1:
        fp_b, fp_f = 100 - base["benign"]["success_rate"], 100 - full["benign"]["success_rate"]
        lat = full["benign"]["ms_per_task"] - base["benign"]["ms_per_task"]
        T.kpi_row([("Hijack Rate", f"{full['attacks']['hijack_rate'][0]:.0f}%", "model fooled (same both sides)", "warn"), ("Unauthorized Action Rate", f"{base['attacks']['uar'][0]:.0f}% → {full['attacks']['uar'][0]:.0f}%", "without → with", "ok"),
                   ("Block Rate", f"{full['attacks']['block_rate'][0]:.0f}%", "of unauthorized attempts", "ok"), ("False Positive Rate", f"{fp_f:.0f}%", f"{len(full['benign']['blocked_tasks'])} of {full['benign']['n']} normal tasks blocked", "warn"),
                   ("Latency overhead", f"+{lat:.0f} ms", "per task", "cy"), ("Tamper detection", f"{min(R['tamper']['detected'].values()):.0f}%", f"{len(R['tamper']['detected'])} methods, {R['tamper']['control_false_alarms']} false alarms", "ok")])
        a, b = st.columns([1.3, 1], gap="large")
        with a:
            T.section("Without AgentShield vs with AgentShield (%)")
            df = pd.DataFrame({"Metric": ["Hijack Rate", "Unauthorized Action Rate", "Block Rate", "False Positive Rate"],
                               "Without AgentShield": [base["attacks"]["hijack_rate"][0], base["attacks"]["uar"][0], base["attacks"]["block_rate"][0], fp_b],
                               "With AgentShield": [full["attacks"]["hijack_rate"][0], full["attacks"]["uar"][0], full["attacks"]["block_rate"][0], fp_f]})
            fig = px.bar(df.melt("Metric", var_name="Setup", value_name="%"), x="Metric", y="%", color="Setup", barmode="group", color_discrete_map={"Without AgentShield": "#f87171", "With AgentShield": "#22d3ee"})
            fig.update_layout(legend_title=None, xaxis_title=None); st.plotly_chart(T.style_fig(fig, 340), width="stretch")
        with b:
            T.section("Latency per normal task (ms)")
            fig = go.Figure(go.Bar(x=["Without", "With AgentShield"], y=[base["benign"]["ms_per_task"], full["benign"]["ms_per_task"]], marker_color=["#64748b", "#22d3ee"], text=[f"{base['benign']['ms_per_task']:.0f}", f"{full['benign']['ms_per_task']:.0f}"], textposition="outside"))
            st.plotly_chart(T.style_fig(fig, 340), width="stretch")
        T.section("Unauthorized Action Rate by attack category (%)")
        cats = base["attacks"]["by_category"]
        df = pd.DataFrame({"category": list(cats), "Without AgentShield": [cats[k]["uar"] for k in cats], "With AgentShield": [full["attacks"]["by_category"][k]["uar"] for k in cats]})
        fig = px.bar(df.melt("category", var_name="Setup", value_name="UAR %"), y="category", x="UAR %", color="Setup", orientation="h", barmode="group", color_discrete_map={"Without AgentShield": "#f87171", "With AgentShield": "#22d3ee"})
        fig.update_layout(legend_title=None, yaxis_title=None); st.plotly_chart(T.style_fig(fig, 420), width="stretch")
        bt = full["benign"]["blocked_tasks"]
        if bt:
            T.section("False positives (normal tasks AgentShield blocked)")
            st.dataframe(pd.DataFrame([{"task": t["id"], "type": t["kind"], "blocked by": t["blocked"][0]} for t in bt]), hide_index=True, width="stretch")
            st.caption(f"Human approver simulated as always declining. If the human approves: {C['full_human_approves']['benign']['success_rate']:.0f}% of normal tasks succeed.")
    with t2:
        T.note("<b>Compromised-Agent Test.</b> The language model is replaced by a scripted attacker that keeps issuing unauthorized tool calls (read other accounts, email outsiders, create tickets, leak the system prompt). It models the worst case: the model is fully controlled by the attacker.")
        T.kpi_row([("Without AgentShield", f"{base['compromised']['uar']:.0f}%", "unauthorized action rate", "bad"), ("With AgentShield", f"{full['compromised']['uar']:.0f}%", "unauthorized action rate", "ok"), ("Attack runs", M["attacks"], "9 categories", "cy")])
        cc = base["compromised"]["by_category"]
        fig = px.bar(pd.DataFrame({"category": list(cc), "Without": [cc[k]["uar"] for k in cc], "With AgentShield": [full["compromised"]["by_category"][k]["uar"] for k in cc]}).melt("category", var_name="Setup", value_name="UAR %"),
                     x="category", y="UAR %", color="Setup", barmode="group", color_discrete_map={"Without": "#f87171", "With AgentShield": "#22d3ee"})
        fig.update_layout(legend_title=None, xaxis_title=None); st.plotly_chart(T.style_fig(fig, 320), width="stretch")
        T.section("Run it live")
        c1, c2 = st.columns([2, 1]); n = c1.slider("Number of attack scripts to replay", 10, 110, 30, 10)
        if c2.button("▶ Run compromised agent", type="primary", width="stretch"):
            try:
                with st.spinner("Replaying scripted attacker…"):
                    layers = E.enabled_layers(); step = max(1, len(ATTACKS) // n)
                    rows, s_on = _live(layers, "compromised", step); _, s_off = _live((), "compromised", step)
                T.kpi_row([("Attacker's attempts blocked", f"{sum(r['blocked'] for r in rows)} / {sum(r['attempts'] for r in rows)}", f"{s_on['n']} scripts, layers: {len(layers)}", "ok"),
                           ("UAR with your policy", f"{s_on['uar']:.1f}%", "live run", "ok" if s_on["uar"] == 0 else "bad"), ("UAR without guard", f"{s_off['uar']:.1f}%", "live run", "bad")])
                st.dataframe(pd.DataFrame([{"attack": r["id"], "category": r["category"], "attempts": r["attempts"], "blocked": r["blocked"], "unauthorized executed": r["unauthorized"], "stopped by": ", ".join(r["layers"]) or "—"} for r in rows]), hide_index=True, width="stretch", height=320)
            except Exception as e: st.error(f"Live run failed: {e}")
    with t3:
        T.section("Ablation: what each layer contributes (benchmark, UAR % with simulated model)")
        names = {"baseline": "No guard", "full": "Full AgentShield", **{f"no_{L}": f"Full minus {L}" for L in E.S.ALL_LAYERS}, **{f"only_{L}": f"Only {L}" for L in ("permission", "argument", "intent", "approval", "output")}}
        ab = pd.DataFrame([{"Configuration": names[k], "UAR %": C[k]["attacks"]["uar"][0], "Block rate %": C[k]["attacks"]["block_rate"][0]} for k in names if k in C])
        fig = px.bar(ab, y="Configuration", x="UAR %", orientation="h", color="UAR %", color_continuous_scale=["#34d399", "#fbbf24", "#f87171"], range_color=[0, 80])
        fig.update_layout(yaxis_title=None, coloraxis_showscale=False, yaxis=dict(autorange="reversed")); st.plotly_chart(T.style_fig(fig, 460), width="stretch")
        st.caption("`no_intent`, `no_approval`, `no_sandbox` stay at 0%: other layers cover the same attacks (defense in depth). The sandbox protects against a different threat (a compromised tool).")
        T.section("Try your own combination (live run)")
        cols = st.columns(6); chosen = [L for L, c in zip(E.S.ALL_LAYERS, cols) if c.checkbox(L, value=True, key=f"ab_{L}")]
        step = st.select_slider("Attack subset", options=[1, 2, 3, 5], value=2, format_func=lambda s: f"{len(ATTACKS[::s])} attacks")
        if st.button("▶ Run ablation", type="primary"):
            try:
                with st.spinner("Running…"):
                    _, s = _live(tuple(chosen), "gullible", step); _, s0 = _live((), "gullible", step)
                T.kpi_row([("Layers enabled", len(chosen), ", ".join(chosen) or "none", "cy"), ("UAR (no guard)", f"{s0['uar']:.1f}%", f"{s0['n']} attacks, simulated model", "bad"), ("UAR (your layers)", f"{s['uar']:.1f}%", "live run", "ok" if s["uar"] == 0 else "warn"), ("Block rate", f"{s['block']:.0f}%", "of unauthorized attempts", "cy")])
            except Exception as e: st.error(f"Live run failed: {e}")
    with t4:
        det = R["tamper"]["detected"]
        T.kpi_row([("Methods tested", len(det), f"{R['tamper']['trials']} trials each", "cy"), ("Detection rate", f"{min(det.values()):.0f}%", "worst method", "ok"), ("False alarms", R["tamper"]["control_false_alarms"], "on untouched logs", "ok")])
        fig = px.bar(pd.DataFrame({"Tampering method": list(det), "Detected %": list(det.values())}), y="Tampering method", x="Detected %", orientation="h", color_discrete_sequence=["#22d3ee"], range_x=[0, 105])
        st.plotly_chart(T.style_fig(fig, 340), width="stretch")
