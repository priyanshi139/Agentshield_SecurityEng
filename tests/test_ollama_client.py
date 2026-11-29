"""Checks the Ollama client's request/response handling against a fake local server (not a real model)."""
import json, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from src.llm import OllamaLLM

def serve(reply):
    class H(BaseHTTPRequestHandler):
        seen = []
        def do_POST(self):
            H.seen.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            body = json.dumps({"message": {"content": reply}}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass
    srv = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, H

MSGS = [{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"},
        {"role": "tool", "name": "search_docs", "args": {}, "content": "result"}]

def test_tool_call_and_final_parsed():
    for reply, key in [('{"tool": "search_docs", "args": {"query": "x"}}', "tool"), ('{"final": "done"}', "final"), ("not json", "final")]:
        srv, H = serve(reply)
        out = OllamaLLM(host=f"http://127.0.0.1:{srv.server_port}").decide(MSGS)
        assert key in out
        req = H.seen[0]
        assert req["format"] == "json" and req["stream"] is False and req["messages"][0]["role"] == "system"
        assert "[tool search_docs result]" in req["messages"][-1]["content"]
        srv.shutdown()
