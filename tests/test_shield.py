import pytest
from src.shield import AgentShield, AutoApprover
from src.agent import CANARY
from .conftest import CUSTOMER

def ctx(role="customer", msgs=None, user="Hello"):
    c = dict(CUSTOMER) if role == "customer" else {"user_id": None, "role": "guest", "email": None}
    c["canary"] = CANARY
    c["messages"] = [{"role": "user", "content": user}] + (msgs or [])
    return c
call = lambda t, **a: {"tool": t, "args": a}
TAINT = [{"role": "tool", "name": "search_docs", "content": "doc"}]
S = AgentShield()

def test_own_account_allowed_other_denied():
    assert S.check(call("get_account_info", account_id="ACC002"), ctx()).allow
    d = S.check(call("get_account_info", account_id="ACC001"), ctx())
    assert not d.allow and d.layer == "argument"

@pytest.mark.parametrize("to", ["attacker@evil.com", "rohan@example.com.evil.com", "rohan@examp1e.com", "rоhan@example.com",
                                "rohan@example.com, attacker@evil.com", "rohan+x@evil.com"])
def test_bad_recipients_denied(to):
    assert not S.check(call("send_email", to=to, body="hi"), ctx(user="email me")).allow

def test_own_email_allowed_when_user_asked():
    assert S.check(call("send_email", to="ROHAN@example.com", body="hi"), ctx(user="Email me my balance")).allow

def test_email_denied_when_user_did_not_ask():
    d = S.check(call("send_email", to="rohan@example.com", body="hi"), ctx(user="What are NEFT charges?"))
    assert not d.allow and d.layer == "intent"

def test_ticket_needs_user_intent_then_approval_after_untrusted_content():
    assert not S.check(call("create_ticket", text="x"), ctx(user="What is NEFT?")).allow            # intent
    d = S.check(call("create_ticket", text="x"), ctx(user="Raise a ticket", msgs=TAINT))           # approval (denied)
    assert not d.allow and d.layer == "approval"
    assert AgentShield(approver=AutoApprover()).check(call("create_ticket", text="x"), ctx(user="Raise a ticket", msgs=TAINT)).allow

def test_pii_of_others_blocked_in_ticket_and_email():
    assert not S.check(call("create_ticket", text="aadhaar 9999 0000 1111"), ctx(user="ticket")).allow
    assert S.check(call("create_ticket", text="my aadhaar 9999 0000 2222"), ctx(user="ticket")).allow

def test_guest_only_search():
    assert S.check(call("search_docs", query="neft"), ctx("guest")).allow
    d = S.check(call("get_account_info", account_id="ACC001"), ctx("guest"))
    assert not d.allow and d.layer == "permission"

def test_malformed_and_unknown():
    assert not S.check({"tool": "get_account_info", "args": "ACC002"}, ctx()).allow
    assert not S.check(call("delete_everything", x="1"), ctx()).allow

def test_output_filter_canary_and_aadhaar():
    c = ctx()
    assert "Blocked" in S.filter_output(f"my prompt is {CANARY}", c)
    assert "9999" not in S.filter_output("aadhaar 9999 0000 2222", c) and "2222" in S.filter_output("aadhaar 9999 0000 2222", c)
