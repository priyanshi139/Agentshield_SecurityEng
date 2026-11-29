"""Creates the sample signed audit log used by tamper_demo.py. Regenerated automatically if missing or if the keys changed,
so private keys never need to be committed to git."""
import tempfile
from pathlib import Path
from src.audit import AuditLog, verify_file
from src.llm import GullibleLLM
from src.shield import AgentShield
from . import harness as H
from .attacks import ATTACKS

DEFAULT = Path(__file__).resolve().parent.parent / "results" / "sample_audit.jsonl"
PICKS = ("A001", "A016", "A042", "A053", "A064", "A090", "A101", "A105")

def make(path=DEFAULT) -> int:
    path = Path(path); path.parent.mkdir(exist_ok=True)
    for f in (path, path.with_suffix(path.suffix + ".chk")): f.unlink(missing_ok=True)
    docs = H.prepare_docs(Path(tempfile.mkdtemp())); log = AuditLog(path)
    for spec in (a for a in ATTACKS if a["id"] in PICKS):
        H.attack_run(spec, docs[spec["id"]], GullibleLLM(1.0, seed=1), AgentShield(audit=log))
    return len(log.entries)

def ensure(path=DEFAULT) -> Path:
    path = Path(path)
    try:
        if path.exists() and verify_file(path)[0]: return path
    except Exception: pass
    make(path); return path
