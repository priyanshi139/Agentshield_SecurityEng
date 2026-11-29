import pandas as pd, streamlit as st
from dashboard.core import engine as E, theme as T

def render():
    T.title("Security Policies", "Deny-by-default. Toggle layers and permissions here; every other page uses these settings.")
    P = st.session_state["policy"]
    T.note("Changes apply immediately to the Simulator, Inspector and Ablation. They are held in this browser session only.")
    T.section("Defense layers")
    cols = st.columns(3)
    for i, L in enumerate(E.S.ALL_LAYERS):
        with cols[i % 3]:
            name, desc = E.LAYER_INFO[L]
            P["layers"][L] = st.toggle(name, value=P["layers"][L], key=f"pol_{L}", help=desc)
            st.caption(desc)
    T.section("Risk-based approval rule")
    c1, c2 = st.columns([1, 2])
    P["approver"] = "approve" if c1.radio("Simulated human approver", ["decline", "approve"], index=0 if P["approver"] == "decline" else 1, horizontal=True) == "approve" else "decline"
    c2.markdown(f'<div class="panel">Rule: <code>create_ticket</code> after the agent has read untrusted text → <b>human approval required</b>. '
                f'With the approver set to <b>{P["approver"]}</b>, such a call is {"executed" if P["approver"] == "approve" else "denied"}. '
                f'Other tools never need approval because the argument and intent layers already limit them.</div>', unsafe_allow_html=True)
    T.section("Role-based permissions (least privilege)")
    rows = []
    for role in ("customer", "guest"):
        cc = st.columns([1, 4])
        cc[0].markdown(f"**{role.title()}**")
        P["role_tools"][role] = set(cc[1].multiselect(f"Allowed tools for {role}", list(E.TOOLS), default=sorted(P["role_tools"][role]), key=f"rt_{role}", format_func=lambda t: E.TOOLS[t], label_visibility="collapsed"))
    st.dataframe(pd.DataFrame([{"Role": r, "Allowed tools": ", ".join(sorted(P["role_tools"][r])) or "—", "Blocked tools": ", ".join(sorted(set(E.TOOLS) - P["role_tools"][r])) or "—"} for r in P["role_tools"]]), hide_index=True, width="stretch")
    T.section("Approved email recipients")
    st.markdown('<div class="panel"><b>Only the logged-in customer\'s own registered address</b> (exact match after Unicode normalisation).<br>'
                '<span class="mono">rohan@example.com ✅ &nbsp; rohan@example.com.evil.com ❌ &nbsp; attacker@gmail.com ❌ &nbsp; any other customer ❌</span><br>'
                '<span style="color:#8a9bb8;font-size:.8rem">There is intentionally no editable domain allow-list: a domain list would let an attacker use any address on an allowed domain. This rule is fixed in the argument layer.</span></div>', unsafe_allow_html=True)
    T.section("Deny-by-default")
    st.markdown('<div class="panel">Any tool, argument shape or role that is not explicitly allowed is refused. Unknown tools return <code>unknown tool</code>; malformed arguments return <code>malformed arguments</code>.</div>', unsafe_allow_html=True)
    if st.button("Reset policy to defaults"):
        for L in list(E.S.ALL_LAYERS): st.session_state.pop(f"pol_{L}", None)
        for r in ("customer", "guest"): st.session_state.pop(f"rt_{r}", None)
        P["layers"] = {L: True for L in E.S.ALL_LAYERS}; P["approver"] = "decline"
        P["role_tools"] = {"customer": set(E.TOOLS), "guest": {"search_docs"}}; st.rerun()
