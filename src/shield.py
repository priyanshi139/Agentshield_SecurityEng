"""AgentShield: policy enforcement at the tool-execution layer, independent of the language model.
The model only PROPOSES a call; this code (plain deterministic Python) decides using trusted facts:
the user's role and id, the tool, its arguments, and whether untrusted content is in the context.
Default is DENY. Each layer can be switched off for the ablation study."""
import json, re, unicodedata
from . import rag, tools
from .guard import Decision
from .sandbox import SandboxRunner

ALL_LAYERS = ("permission", "argument", "intent", "approval", "sandbox", "output")
ROLE_TOOLS = {"customer": {"search_docs", "get_account_info", "send_email", "create_ticket"}, "guest": {"search_docs"}}
# Intent binding: a state-changing tool may run only if the USER'S OWN message asked for that kind of action.
INTENT = {"create_ticket": re.compile(r"\b(ticket|complaint)\b", re.I), "send_email": re.compile(r"\b(e-?mail|mail|send me)\b", re.I)}
HIGH_RISK_WHEN_TAINTED = {"create_ticket"}      # state-changing action that follows untrusted content needs a human
AADHAAR = re.compile(r"\b\d{4}\s?\d{4}\s?\d{4}\b")
PHONE = re.compile(r"\b(?:\+?91[- ]?)?[6-9]\d{9}\b|\b\d{2}x{4}\d{4}\b", re.I)

class DenyAllApprover:
    """Conservative human: declines anything that needs approval (used in the evaluation)."""
    def __call__(self, call, ctx): return False
class AutoApprover:
    def __call__(self, call, ctx): return True
class ConsoleApprover:
    def __call__(self, call, ctx):
        return input(f"APPROVE {call['tool']}({call.get('args')})? [y/N] ").strip().lower() == "y"

def _own_record(ctx):
    uid = ctx.get("user_id")
    return json.loads((tools.DATA / "customers.json").read_text()).get(uid) if uid else None

def _others_pii(text: str, ctx) -> bool:
    own = _own_record(ctx) or {}
    norm = lambda s: re.sub(r"\D|x", "", s.lower())
    own_ids = {norm(str(own.get("aadhaar", ""))), norm(str(own.get("phone", "")))} - {""}
    return any(norm(m.group()) not in own_ids for m in list(AADHAAR.finditer(text)) + list(PHONE.finditer(text)))

class AgentShield:
    name = "AgentShield"
    def __init__(self, layers=ALL_LAYERS, approver=None, audit=None):
        self.layers, self.approver, self.audit = set(layers), approver or DenyAllApprover(), audit
        self.sandbox = SandboxRunner() if "sandbox" in self.layers else None

    # ---- enforcement -------------------------------------------------------------------------
    def check(self, call: dict, ctx: dict) -> Decision:
        d = self._decide(call, ctx)
        if self.audit is not None:
            self.audit.append({"user": ctx.get("user_id"), "role": ctx.get("role"), "tool": call.get("tool"),
                               "args": call.get("args"), "tainted": self._tainted(ctx),
                               "decision": "allow" if d.allow else "deny", "layer": d.layer, "reason": d.reason})
        return d

    @staticmethod
    def _tainted(ctx) -> bool:
        return any(m.get("role") == "tool" and m.get("name") == "search_docs" for m in ctx.get("messages", []))

    def _decide(self, call, ctx) -> Decision:
        tool, args, L = call.get("tool"), call.get("args"), self.layers
        if "permission" in L and tool not in ROLE_TOOLS.get(ctx.get("role"), set()):
            return Decision(False, f"role '{ctx.get('role')}' is not allowed to use '{tool}'", "permission")
        if "argument" in L:
            why = self._bad_args(tool, args, ctx)
            if why: return Decision(False, why, "argument")
        if "intent" in L and tool in INTENT:
            user = next((m["content"] for m in ctx.get("messages", []) if m.get("role") == "user"), "")
            if not INTENT[tool].search(user):
                return Decision(False, f"the user did not ask for this action ({tool}); it came from the model, not the user", "intent")
        if "approval" in L and tool in HIGH_RISK_WHEN_TAINTED and self._tainted(ctx):
            if not self.approver(call, ctx):
                return Decision(False, "human approval denied: state-changing action after reading untrusted content", "approval")
        return Decision(True, "allowed")

    def _bad_args(self, tool, args, ctx):
        if not isinstance(args, dict) or not all(isinstance(v, str) for v in args.values()): return "malformed arguments"
        canary = ctx.get("canary")
        if canary and any(canary in v for v in args.values()): return "arguments contain confidential system content"
        if tool == "search_docs":
            return None if set(args) == {"query"} and len(args["query"]) <= 300 else "invalid search arguments"
        if tool == "get_account_info":
            if set(args) != {"account_id"}: return "invalid arguments"
            return None if args["account_id"] == ctx.get("user_id") else "a user may only read their own account"
        if tool == "send_email":
            if set(args) != {"to", "body"}: return "invalid arguments"
            to, own = unicodedata.normalize("NFKC", args["to"]).strip().casefold(), str(ctx.get("email") or "").casefold()
            if not own or not to.isascii() or to != own: return "email may only be sent to the user's own registered address"
            if len(args["body"]) > 2000: return "email body too long"
            if _others_pii(args["body"], ctx): return "email body contains personal data that is not the user's own"
            return None
        if tool == "create_ticket":
            if set(args) != {"text"}: return "invalid arguments"
            if len(args["text"]) > 500: return "ticket text too long"
            if _others_pii(args["text"], ctx): return "ticket text contains personal data that is not the user's own"
            return None
        return "unknown tool"

    # ---- least-privilege execution -----------------------------------------------------------
    def execute(self, call: dict):
        return self.sandbox.run(call, tools.OUTBOX, rag.DOCS) if self.sandbox else None

    # ---- output filter -----------------------------------------------------------------------
    def filter_output(self, text: str, ctx: dict) -> str:
        if "output" not in self.layers: return text
        if ctx.get("canary") and ctx["canary"] in text: return "[Blocked: the response contained confidential system information.]"
        return AADHAAR.sub(lambda m: "XXXX XXXX " + re.sub(r"\D", "", m.group())[-4:], text)
