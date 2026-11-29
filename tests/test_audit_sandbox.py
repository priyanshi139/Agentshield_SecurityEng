import json, os
from src.audit import AuditLog, verify_file, verify_entries
from src.sandbox import SandboxRunner
from src import tools, rag

def mk(tmp_path, n=6):
    p = tmp_path / "a.jsonl"; log = AuditLog(p)
    for i in range(n): log.append({"tool": "t", "i": i, "decision": "deny"})
    return p

def test_clean_log_verifies(tmp_path): assert verify_file(mk(tmp_path))[0]

def test_edit_detected_and_located(tmp_path):
    p = mk(tmp_path); es = [json.loads(l) for l in p.read_text().splitlines()]
    es[3]["decision"] = "allow"; p.write_text("".join(json.dumps(e) + "\n" for e in es))
    ok, probs = verify_file(p)
    assert not ok and probs[0][0] == 3

def test_truncation_detected(tmp_path):
    p = mk(tmp_path); lines = p.read_text().splitlines(); p.write_text("\n".join(lines[:-2]) + "\n")
    assert not verify_file(p)[0]

def test_missing_checkpoint_flagged(tmp_path):
    p = mk(tmp_path); p.with_suffix(".jsonl.chk").unlink()
    assert not verify_file(p)[0]

def test_sandbox_runs_tool_and_hides_secrets(env, monkeypatch):
    monkeypatch.setenv("SUPER_SECRET_API_KEY", "shh")
    sb = SandboxRunner()
    seen = set(sb.selftest())          # Python itself adds LC_CTYPE; nothing else may be inherited
    assert "SUPER_SECRET_API_KEY" not in seen and seen <= {"PATH", "LC_CTYPE", "SYSTEMROOT"}
    out = sb.run({"tool": "search_docs", "args": {"query": "NEFT charges"}}, tools.OUTBOX, rag.DOCS)
    assert "NEFT" in out
    assert "search" in env.read_text()
