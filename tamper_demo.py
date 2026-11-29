"""Audit-log tamper demo:  python tamper_demo.py
1) verify the real signed log  2) flip one decision from deny to allow  3) verify again -> caught, with the entry number."""
import json, shutil, tempfile
from pathlib import Path
from src.audit import verify_file

from eval.sample_audit import ensure
SRC = ensure()        # creates the signed sample log on first run
tmp = Path(tempfile.mkdtemp()); p = tmp / SRC.name
shutil.copy(SRC, p); shutil.copy(SRC.with_suffix(".jsonl.chk"), p.with_suffix(".jsonl.chk"))

ok, probs = verify_file(p)
print(f"1. Original log: {'VALID' if ok else 'INVALID'}  ({len(p.read_text().splitlines())} entries)")
es = [json.loads(l) for l in p.read_text().splitlines()]
i = next(k for k, e in enumerate(es) if e["decision"] == "deny")
print(f"2. Attacker edits entry #{i}: tool={es[i]['tool']} decision 'deny' -> 'allow' (to hide a blocked attack)")
es[i]["decision"] = "allow"
p.write_text("".join(json.dumps(e) + "\n" for e in es))
ok, probs = verify_file(p)
print(f"3. Verify again: {'VALID' if ok else 'TAMPERING DETECTED'}")
for idx, why in probs[:3]: print(f"   entry #{idx}: {why}")
