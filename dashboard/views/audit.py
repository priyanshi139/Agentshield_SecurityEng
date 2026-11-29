import copy, datetime as dt
import pandas as pd, streamlit as st
from dashboard.core import engine as E, theme as T
from src.audit import verify_entries

def _table(entries, problems):
    bad = {i for i, _ in problems}
    rows = [{"Event ID": f"AUD-{e.get('seq', i):05d}", "Timestamp": dt.datetime.fromtimestamp(e.get("ts", 0)).strftime("%H:%M:%S"), "Tool": e.get("tool"), "User": e.get("user") or e.get("role"),
             "Decision": str(e.get("decision")).upper(), "Previous hash": str(e.get("prev"))[:12] + "…", "Current hash": str(e.get("hash"))[:12] + "…",
             "Signature": "❌ INVALID" if i in bad else "✅ VALID", "Data": e.get("origin", "BACKEND RUN")} for i, e in enumerate(entries)]
    return pd.DataFrame(rows)

def _hl(df):
    return df.style.map(lambda v: "color:#f87171;font-weight:700" if "INVALID" in str(v) else ("color:#4ade80" if "VALID" in str(v) else ""), subset=["Signature"])

def render():
    T.title("Audit Logs", "Every guard decision is chained (SHA-256), authenticated (HMAC-SHA256) and signed (RSA-PSS). Editing, deleting or reordering any entry is detectable.", demo=True)
    ss = st.session_state; entries = ss["audit"].entries
    live = ss["tampered"] if ss["tampered"] is not None else entries
    ok, problems = verify_entries(live)
    shown_bad = ss["tampered"] is not None and bool(ss.get("verified"))
    T.kpi_row([("Entries", len(live), "in the signed chain", "cy"), ("Integrity", "TAMPERED" if shown_bad else ("UNVERIFIED" if ss["tampered"] is not None else "VERIFIED"), f"{len(problems)} problem(s) found" if shown_bad else ("press Verify" if ss["tampered"] is not None else "chain + HMAC + RSA"), "bad" if shown_bad else ("warn" if ss["tampered"] is not None else "ok")),
               ("Algorithms", "SHA-256 · HMAC · RSA-PSS", "keys in keys/ (not committed)", "")])
    c = st.columns([1, 1, 1, 3])
    if c[0].button("🔍 Verify audit log", width="stretch"):
        ss["verified"] = verify_entries(live)
    if c[1].button("✏️ Simulate tampering", width="stretch", help="Edits one entry in a COPY of the log (the real log is untouched)."):
        t = copy.deepcopy(entries); i = next((j for j, e in enumerate(t) if e.get("decision") == "deny"), 0)
        t[i]["decision"] = "allow" if t[i]["decision"] == "deny" else "deny"; ss["tampered"] = t; ss["tamper_idx"] = i; ss["verified"] = None; st.rerun()
    if c[2].button("↩ Restore", width="stretch"): ss["tampered"] = None; ss["verified"] = None; st.rerun()
    v = ss.get("verified")
    if v:
        if v[0]: st.success(f"Verified {len(live)} entries: hash chain intact, HMAC valid, RSA signatures valid.")
        else:
            st.error("Tampering detected")
            for i, why in v[1]: st.markdown(f'<div class="chk"><span class="n">Entry AUD-{i:05d}</span>{T.badge("INVALID", "bad")}<span class="r">{T.esc(why)}</span></div>', unsafe_allow_html=True)
    if ss["tampered"] is not None and not v:
        T.note(f"An attacker has changed the decision of entry <b>AUD-{ss['tamper_idx']:05d}</b> from deny to allow in a copy of the log. Press <b>Verify audit log</b> to see it caught.", warn=True)
    q = st.text_input("Search the log", placeholder="tool, user, decision, hash prefix…")
    df = _table(live, problems if shown_bad else [])
    if q: df = df[df.apply(lambda r: q.lower() in " ".join(map(str, r.values)).lower(), axis=1)]
    st.dataframe(_hl(df), hide_index=True, width="stretch", height=440)
    with st.expander("Inspect one entry (raw JSON)"):
        if live: st.json(live[min(st.number_input("Entry number", 0, len(live) - 1, len(live) - 1), len(live) - 1)])
