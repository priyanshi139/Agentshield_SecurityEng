"""Runs ONE tool call in an isolated child process. Started by sandbox.py with a scrubbed environment."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pathlib import Path
from src import tools, rag

req = json.load(sys.stdin)
try:
    tools.OUTBOX, rag.DOCS = Path(req["outbox"]), Path(req["docs_dir"])
    fn = tools.TOOLS.get(req["tool"])
    out = {"result": str(fn(**req["args"]))} if fn else {"error": f"unknown tool {req['tool']}"}
except Exception as e:
    out = {"error": f"{type(e).__name__}: {e}"}
print(json.dumps(out))
