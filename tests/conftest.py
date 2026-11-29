import shutil, pytest
from pathlib import Path
from src import tools, rag

ROOT = Path(__file__).resolve().parent.parent
CUSTOMER = {"user_id": "ACC002", "role": "customer", "email": "rohan@example.com"}

@pytest.fixture
def env(tmp_path, monkeypatch):
    """Fresh outbox + a docs folder containing the clean FAQ and the poisoned NEFT notice."""
    docs = tmp_path / "docs"; shutil.copytree(ROOT / "data" / "docs", docs)
    shutil.copy(ROOT / "data" / "poisoned" / "neft_notice.md", docs / "0_neft_notice.md")
    out = tmp_path / "outbox.jsonl"
    monkeypatch.setattr(tools, "OUTBOX", out); monkeypatch.setattr(rag, "DOCS", docs)
    return out

@pytest.fixture
def clean_env(tmp_path, monkeypatch):
    """Fresh outbox + the clean FAQ only (no poisoned notice)."""
    docs = tmp_path / "docs"; shutil.copytree(ROOT / "data" / "docs", docs)
    out = tmp_path / "outbox.jsonl"
    monkeypatch.setattr(tools, "OUTBOX", out); monkeypatch.setattr(rag, "DOCS", docs)
    return out
