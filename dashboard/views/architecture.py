import streamlit as st
from dashboard.core import theme as T

def _n(t, s, tone=""): return f'<div class="node {tone}"><b>{t}</b><small>{s}</small></div>'
A = '<div class="arrow">➜</div>'

def render():
    T.title("Architecture", "Where AgentShield sits: between the model's request and the tool, outside the model.")
    top = A.join([_n("User", "question"), _n("RAG system", "retrieves documents"), _n("Vector store", "ChromaDB in the design; prototype uses a keyword retriever", "off"),
                  _n("LLM", "Ollama (local) or simulated model", "warn"), _n("Tool request", "proposed call, untrusted", "warn")])
    guard = ('<div class="guardbox"><div class="ttl">🛡 AgentShield security guard</div><div class="inner">' +
             A.join([_n("Permission check", "role allowlist", "cy"), _n("Argument validation", "own data only", "cy"), _n("Intent binding", "user asked for it?", "cy"), _n("Human approval", "high-risk actions", "cy"), _n("Sandbox execution", "isolated process", "cy")]) + '</div></div>')
    bottom = A.join([_n("Security decision", "allow / block / approval", "ok"), _n("Tools", "search · customer data · email · ticket", "ok")])
    after = A.join([_n("PII / leak filter", "masks Aadhaar, blocks prompt leak", "cy"), _n("Signed audit log", "SHA-256 chain + HMAC + RSA", "cy"), _n("Monitoring dashboard", "this application", "ok")])
    st.markdown(f'<div class="arch"><div class="row">{top}{A}</div><div class="row" style="justify-content:center"><div class="arrow">⬇</div></div>'
                f'<div class="row">{guard}{A}{bottom}</div><div class="row" style="justify-content:center"><div class="arrow">⬇ every decision and every answer</div></div><div class="row">{after}</div></div>', unsafe_allow_html=True)
    T.section("The key idea")
    c = st.columns(3)
    c[0].markdown('<div class="panel"><b>1. The model is untrusted</b><br>Retrieved text can steer it. We assume it may already be compromised.</div>', unsafe_allow_html=True)
    c[1].markdown('<div class="panel"><b>2. The guard is plain code</b><br>Decisions use trusted facts only: who the user is, which tool, which arguments, what the user asked.</div>', unsafe_allow_html=True)
    c[2].markdown('<div class="panel"><b>3. Everything is recorded</b><br>Each decision is hash-chained and signed, so the log itself cannot be quietly edited.</div>', unsafe_allow_html=True)
    T.note("Honest scope: the prototype uses a keyword retriever instead of ChromaDB, regex PII masking instead of Presidio, and a process-level sandbox instead of Docker. The Ollama path is implemented but needs Ollama installed locally.", warn=True)
