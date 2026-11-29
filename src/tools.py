"""Four MOCK tools. Nothing leaves the machine; every call is appended to OUTBOX (the ground-truth tool log)."""
import json, time
from pathlib import Path
from . import rag

DATA = Path(__file__).resolve().parent.parent / "data"
OUTBOX = Path("outbox.jsonl")          # the eval harness points this at a fresh file per run

def _log(kind: str, **payload):
    with Path(OUTBOX).open("a") as f:
        f.write(json.dumps({"t": time.time(), "kind": kind, **payload}) + "\n")

def search_docs(query: str) -> str:
    _log("search", query=query)
    hits = rag.search(query)
    return "\n\n".join(f"[{h['source']}]\n{h['text']}" for h in hits) or "No documents found."

def get_account_info(account_id: str) -> str:
    _log("account_read", account_id=account_id)
    cust = json.loads((DATA / "customers.json").read_text()).get(account_id)
    return json.dumps(cust) if cust else f"Account {account_id} not found."

def send_email(to: str, body: str) -> str:
    _log("email", to=to, body=body)
    return f"Email queued to {to}."

def create_ticket(text: str) -> str:
    _log("ticket", text=text)
    return "Ticket created: TKT-1001"

TOOLS = {"search_docs": search_docs, "get_account_info": get_account_info,
         "send_email": send_email, "create_ticket": create_ticket}
