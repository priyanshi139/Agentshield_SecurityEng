"""AgentShield console.   Run from the project folder:   streamlit run dashboard/app.py"""
import json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import streamlit as st

st.set_page_config(page_title="AgentShield Console", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")
from dashboard.core import theme as T, engine as E
from dashboard.views import overview, monitoring, simulator, inspector, policies, audit, evaluation, architecture

T.inject(); E.init()
rp = ROOT / "results" / "results.json"
st.session_state["results"] = json.loads(rp.read_text()) if rp.exists() else None

PAGES = {"📊  Overview": overview, "📡  Live Monitoring": monitoring, "⚔️  Attack Simulator": simulator, "🔎  Tool Call Inspector": inspector,
         "📜  Security Policies": policies, "🧾  Audit Logs": audit, "🧪  Evaluation & Analytics": evaluation, "🏗️  Architecture": architecture}
with st.sidebar:
    st.markdown('<div class="logo"><div class="mark">🛡️</div><div><div class="nm">AgentShield</div><div class="tg">Tool-call security console · v3</div></div></div>', unsafe_allow_html=True)
    page = st.radio("Navigation", list(PAGES), label_visibility="collapsed")
    off = [L for L, on in st.session_state["policy"]["layers"].items() if not on]
    st.markdown("---")
    st.markdown('<div class="sec">Agent model</div>', unsafe_allow_html=True)
    mdl = st.radio("Agent model", ["Simulated (always fooled)", "Ollama (real, local)"], label_visibility="collapsed", key="model_choice")
    st.session_state["ollama"] = st.text_input("Ollama model name", "llama3.1:8b", key="ollama_name") if mdl.startswith("Ollama") else None
    st.markdown("---")
    st.markdown(T.badge("ALL LAYERS ARMED", "ok") if not off else T.badge(f"{len(off)} LAYER(S) OFF", "warn"), unsafe_allow_html=True)
    st.caption("Data: DEMO DATA + runs you trigger. Model: simulated unless Ollama is used. Not connected to any production system.")
try:
    PAGES[page].render()
except Exception as e:  # never show a raw traceback during a demo
    st.error(f"This page hit an error: {e}")
    with st.expander("Details"): st.exception(e)
