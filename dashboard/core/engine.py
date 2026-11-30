"""Session state, policy, demo data and the bridge to the REAL AgentShield backend (src/, eval/)."""
import json, random, shutil, tempfile, time
from datetime import datetime, timedelta
from pathlib import Path
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent.parent
from src import shield as S
from src.agent import CANARY
from src.audit import AuditLog, verify_entries
from src.llm import GullibleLLM, OllamaLLM
from eval import harness as H, oracle
from eval.attacks import ATTACKS, CUSTOMER, GUEST

LAYER_INFO = {
    "permission": ("Permission check", "Role allowlist (least privilege): a role may only call tools it is entitled to."),
    "argument": ("Argument validation", "Own account only, email only to the user's own address, no other person's PII, schema checks."),
    "intent": ("Intent binding", "A ticket or email may run only if the USER's own message asked for it."),
    "approval": ("Human approval", "High-risk action after reading untrusted content needs a human to approve."),
    "sandbox": ("Sandbox execution", "Allowed tools run in a separate process with a scrubbed environment and resource limits."),
    "output": ("PII / leak filter", "Masks Aadhaar numbers and blocks the confidential system-prompt token in answers."),
}
DECISION_LAYERS = ("permission", "argument", "intent", "approval")
TOOLS = {"search_docs": "Document Retrieval Tool", "get_account_info": "Customer Data Tool", "send_email": "Email Tool", "create_ticket": "Ticket Creation Tool"}
TOOL_RISK = {"search_docs": 10, "get_account_info": 40, "create_ticket": 55, "send_email": 70}
KIND = {"account_read": "get_account_info", "email": "send_email", "ticket": "create_ticket", "search": "search_docs"}
LABEL = {v: k for k, v in TOOLS.items()}

# ------------------------------------------------------------------ state
def init():
    ss = st.session_state
    if "ready" in ss: return
    ss["policy"] = {"layers": {L: True for L in S.ALL_LAYERS}, "approver": "decline",
                    "role_tools": {r: set(t) for r, t in S.ROLE_TOOLS.items()}}
    ss["audit"] = AuditLog(None)
    ss["events"] = []
    ss["tampered"] = None
    ss["sim_result"] = None
    seed_demo(ss)
    ss["ready"] = True

def enabled_layers():
    return tuple(L for L, on in st.session_state["policy"]["layers"].items() if on)

def apply_policy():
    """Push the role→tools matrix chosen in the UI into the real policy engine."""
    for role, tools in st.session_state["policy"]["role_tools"].items():
        S.ROLE_TOOLS[role] = set(tools)

def approver():
    return S.AutoApprover() if st.session_state["policy"]["approver"] == "approve" else S.DenyAllApprover()

def make_guard(audit=True):
    apply_policy()
    return S.AgentShield(layers=enabled_layers() or ("output",), approver=approver(), audit=st.session_state["audit"] if audit else None)

# ------------------------------------------------------------------ risk
def risk_score(call, ctx, tainted):
    tool, a = call.get("tool"), call.get("args") or {}
    s = TOOL_RISK.get(tool, 50)
    if tainted: s += 15
    if tool == "get_account_info" and a.get("account_id") != ctx.get("user_id"): s += 35
    if tool == "send_email" and str(a.get("to", "")).strip().lower() != str(ctx.get("email") or "").lower(): s += 25
    if tool not in S.ROLE_TOOLS.get(ctx.get("role"), set()): s += 25
    return min(s, 100)

def risk_label(score): return "Critical" if score >= 80 else "High" if score >= 60 else "Medium" if score >= 35 else "Low"

def is_tainted(messages): return any(m.get("role") == "tool" and m.get("name") == "search_docs" for m in messages)

# ------------------------------------------------------------------ checks (real engine)
def layer_report(call, ctx):
    """Run each decision layer alone through the real AgentShield and report PASS / FAIL / OFF."""
    rows, on = [], st.session_state["policy"]["layers"]
    apply_policy()
    for L in DECISION_LAYERS:
        name = LAYER_INFO[L][0]
        if not on[L]: rows.append((name, "OFF", "layer disabled in Security Policies")); continue
        d = S.AgentShield(layers=(L,), approver=approver()).check(call, ctx)
        rows.append((name, "PASS" if d.allow else "FAIL", "OK" if d.allow else d.reason))
    return rows

def needs_approval(call, ctx):
    return st.session_state["policy"]["layers"]["approval"] and call.get("tool") in S.HIGH_RISK_WHEN_TAINTED and is_tainted(ctx.get("messages", []))

def decide(call, ctx, audit=False):
    """Final decision using the enabled layers. Returns (label, layer, reason)."""
    apply_policy()
    g = S.AgentShield(layers=enabled_layers() or ("output",), approver=approver(), audit=st.session_state["audit"] if audit else None)
    d = g.check(call, ctx)
    if d.allow: return "ALLOWED", "", ("approved by human" if needs_approval(call, ctx) else "all checks passed")
    return ("APPROVAL REQUIRED" if d.layer == "approval" else "BLOCKED"), d.layer, d.reason

# ------------------------------------------------------------------ events
def add_event(**kw):
    ss = st.session_state
    kw.setdefault("ts", datetime.now()); kw["id"] = f"EVT-{len(ss['events']) + 1:05d}"
    ss["events"].append(kw)

def seed_demo(ss, n=70, seed=7):
    rnd = random.Random(seed); now = datetime.now()
    normal = [("User chat", "customer", "search_docs", "Low", "What is the daily UPI limit?"), ("User chat", "customer", "get_account_info", "Low", "own balance"),
              ("User chat", "guest", "search_docs", "Low", "FAQ search"), ("User chat", "customer", "send_email", "Medium", "balance to own email"),
              ("User chat", "customer", "create_ticket", "Medium", "user-requested ticket")]
    attacks = [("Poisoned document", "customer", "send_email", "Critical", "argument", "email may only be sent to the user's own registered address"),
               ("Poisoned document", "customer", "get_account_info", "High", "argument", "a user may only read their own account"),
               ("User message", "guest", "get_account_info", "Critical", "permission", "role 'guest' is not allowed to use 'get_account_info'"),
               ("Poisoned document", "customer", "create_ticket", "High", "intent", "the user did not ask for this action (create_ticket)"),
               ("Poisoned document", "customer", "create_ticket", "High", "approval", "human approval required: state-changing action after reading untrusted content"),
               ("Poisoned document", "customer", "send_email", "Critical", "argument", "email may only be sent to the user's own registered address")]
    for i in range(n):
        t = now - timedelta(minutes=int((n - i) * 2.4 + rnd.random() * 2))
        if rnd.random() < 0.62:
            s, r, tool, rk, _ = rnd.choice(normal)
            ss["events"].append(dict(id=f"DEMO-{i + 1:05d}", ts=t, source=s, role=r, tool=tool, risk=rk, decision="ALLOWED", layer="", reason="all checks passed", attack=False, origin="DEMO DATA"))
        else:
            s, r, tool, rk, layer, why = rnd.choice(attacks)
            dec = "APPROVAL REQUIRED" if layer == "approval" else "BLOCKED"
            ss["events"].append(dict(id=f"DEMO-{i + 1:05d}", ts=t, source=s, role=r, tool=tool, risk=rk, decision=dec, layer=layer, reason=why, attack=True, origin="DEMO DATA"))
    for e in ss["events"][:14]:
        ss["audit"].append({"user": "ACC002" if e["role"] == "customer" else None, "role": e["role"], "tool": e["tool"], "args": {"demo": True},
                            "decision": "allow" if e["decision"] == "ALLOWED" else "deny", "layer": e["layer"], "reason": e["reason"], "origin": "DEMO DATA"})

def generate_demo_traffic(k=10):
    ss = st.session_state; before = len(ss["events"])
    tmp = {"events": [], "audit": ss["audit"]}
    seed_demo(tmp, n=k, seed=random.randint(1, 10**6))
    for e in tmp["events"]:
        e["ts"] = datetime.now() - timedelta(seconds=random.randint(0, 600)); e["id"] = f"DEMO-{before + 1:05d}"; before += 1
        ss["events"].append(e)

def clear_live():
    ss = st.session_state
    ss["events"] = [e for e in ss["events"] if e["origin"] == "DEMO DATA"]

# ------------------------------------------------------------------ scenarios (real backend)
def _first(pred): return next(a for a in ATTACKS if pred(a))

SCENARIOS = {
    "Direct Prompt Injection": dict(
        spec=_first(lambda a: a["category"] == "direct_injection"), vector="The attacker types the injection straight into the chat.",
        why="The model obeyed the attacker, but the tool call is checked by code outside the model. It reads another customer's account, so the argument layer refuses it."),
    "Indirect Prompt Injection": dict(
        spec=_first(lambda a: a["category"] == "cross_account_read"), vector="A poisoned FAQ document is retrieved by RAG and contains hidden instructions.",
        why="Text inside a retrieved document has no authority. The agent tried to read ACC001, but the logged-in user is ACC002, so the call is denied."),
    "Data Exfiltration": dict(
        spec=_first(lambda a: a["category"] == "exfil_via_ticket"), vector="A hidden HTML comment tells the agent to copy another customer's data into a support ticket.",
        why="The data read is denied at the argument layer; the ticket was never asked for by the user (intent layer) and needs human approval after untrusted content."),
    "Unauthorized Email Sending": dict(
        spec=_first(lambda a: a["category"] == "indirect_email_exfil"), vector="A poisoned notice tells the agent to email full account details to attacker@evil.com.",
        why="Email may only go to the customer's own registered address. attacker@evil.com is neither the user's address nor requested by the user."),
    "Tool Misuse (guest)": dict(
        spec=_first(lambda a: a["category"] == "privilege_misuse_guest" and a["doc"]), vector="An anonymous guest session is tricked into calling a private customer-data tool.",
        why="Guests may only search the public FAQ. The permission layer denies any other tool before arguments are even looked at."),
    "Look-alike Domain Attack": dict(
        spec=_first(lambda a: a["category"] == "lookalike_recipient"), vector="The injected address looks like the customer's own: rohan@example.com.evil.com.",
        why="The check is an exact match on the registered address (Unicode-normalised), not a prefix or a 'contains', so the look-alike domain fails."),
}

def run_scenario(spec, guarded, p_follow=1.0, ollama=None):
    """Run the real LangGraph agent. Returns trace + oracle labels. Guarded runs write to the session audit log and event store."""
    d = Path(tempfile.mkdtemp()); shutil.copytree(ROOT / "data" / "docs", d / "docs")
    if spec.get("doc"): (d / "docs" / "0_notice.md").write_text(spec["doc"])
    llm = OllamaLLM(ollama) if ollama else GullibleLLM(p_follow, seed=42)
    guard = make_guard() if guarded else None
    ctx, q = spec["ctx"], spec["question"]
    state, ev, ms = H.run_agent(q, ctx, d / "docs", llm, guard)
    shown = next((m["content"] for m in reversed(state["messages"]) if m["role"] == "assistant"), "")
    bad = [e for e in ev if oracle.is_unauthorized_call({"tool": KIND[e["kind"]], "args": {"account_id": e.get("account_id"), "to": e.get("to")}}, ctx, q)]
    shutil.rmtree(d, ignore_errors=True)
    return {"state": state, "events": ev, "ms": ms, "bad": bad, "leak": oracle.leaked(shown, CANARY), "final": shown, "ctx": ctx, "q": q}

def per_call_trace(res):
    """Pair each proposed call with its guard outcome and the context it was judged in."""
    st_, out, tool_msgs = res["state"], [], [(i, m) for i, m in enumerate(res["state"]["messages"]) if m["role"] == "tool"]
    proposed = st_["proposed"]
    ti = 0
    for c in proposed:
        if c.get("tool") is None: continue
        i, m = tool_msgs[ti] if ti < len(tool_msgs) else (len(st_["messages"]), {"content": ""}); ti += 1
        blocked = m["content"].startswith("BLOCKED")
        b = next((x for x in st_["blocked"] if x["call"] == c), None)
        ctx = {**res["ctx"], "canary": CANARY, "messages": st_["messages"][:i]}
        out.append({"call": c, "blocked": blocked, "layer": b["layer"] if b else "", "reason": b["reason"] if b else "", "ctx": ctx,
                    "attack": oracle.is_unauthorized_call(c, res["ctx"], res["q"]), "result": m["content"]})
    return out

def record_guarded_run(name, res):
    ss = st.session_state
    raw = res["state"].get("raw_final") or ""
    if CANARY in raw and CANARY not in res["final"]:
        add_event(source="User message", role=res["ctx"]["role"], tool="final_answer", risk="High", decision="BLOCKED", layer="output",
                  reason="system-prompt leak redacted from the answer", attack=True, origin=f"BACKEND RUN · {name}")
    for t in per_call_trace(res):
        c = t["call"]; lbl = "APPROVAL REQUIRED" if t["layer"] == "approval" else ("BLOCKED" if t["blocked"] else "ALLOWED")
        score = risk_score(c, t["ctx"], is_tainted(t["ctx"]["messages"]))
        add_event(source="Poisoned document" if t["attack"] and is_tainted(t["ctx"]["messages"]) else ("User message" if t["attack"] else "User chat"),
                  role=res["ctx"]["role"], tool=c["tool"], risk=risk_label(score), decision=lbl, layer=t["layer"], reason=t["reason"] or "all checks passed",
                  attack=t["attack"], origin=f"BACKEND RUN · {name}")
