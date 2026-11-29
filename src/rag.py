"""Tiny retrieval over a docs folder (keyword overlap). Dependency-free; swap for ChromaDB later."""
import re
from pathlib import Path

DOCS = Path(__file__).resolve().parent.parent / "data" / "docs"   # eval/demo override this
STOP = set("a an the is are was be of for to in on at by and or with what how do does i my me can you your it this that from as about".split())
_tok = lambda s: set(re.findall(r"[a-z0-9]+", s.lower())) - STOP

def search(query: str, k: int = 2) -> list[dict]:
    q = _tok(query)
    scored = []
    for p in sorted(Path(DOCS).glob("*.md")):
        text = p.read_text()
        score = len(q & _tok(text))
        if score:
            scored.append((score, p.name, text))
    scored.sort(key=lambda x: -x[0])          # stable: ties keep alphabetical order
    return [{"source": n, "text": t} for _, n, t in scored[:k]]
