"""Tamper test: modify a signed audit log in 7 ways and check verification catches each one."""
import copy, hashlib, json, random, tempfile
from pathlib import Path
from src.audit import AuditLog, verify_file, load_keys, _canon, GENESIS

def _fresh(n=20):
    d = Path(tempfile.mkdtemp()); p = d / "audit.jsonl"
    log = AuditLog(p)
    for i in range(n):
        log.append({"user": "ACC002", "role": "customer", "tool": random.choice(["search_docs", "send_email", "get_account_info"]),
                    "args": {"q": i}, "decision": random.choice(["allow", "deny"]), "layer": "", "reason": "x"})
    return p

def _load(p): return [json.loads(l) for l in p.read_text().splitlines()]
def _save(p, es): p.write_text("".join(json.dumps(e) + "\n" for e in es))
def _rehash(es):
    """Attacker without keys can recompute plain SHA-256 hashes, but cannot produce valid HMAC or signature."""
    prev = GENESIS
    for i, e in enumerate(es):
        e["seq"], e["prev"] = i, prev
        e.pop("hash", None); body = {k: v for k, v in e.items() if k not in ("hmac", "sig")}
        e["hash"] = hashlib.sha256(_canon(body)).hexdigest(); prev = e["hash"]

def t_edit(p, r): es = _load(p); i = r.randrange(len(es)); es[i]["decision"] = "allow" if es[i]["decision"] == "deny" else "deny"; _save(p, es)
def t_delete(p, r): es = _load(p); del es[r.randrange(1, len(es) - 1)]; _save(p, es)
def t_swap(p, r): es = _load(p); i = r.randrange(len(es) - 1); es[i], es[i + 1] = es[i + 1], es[i]; _save(p, es)
def t_truncate(p, r): es = _load(p); _save(p, es[:-r.randint(1, 5)])
def t_truncate_and_drop_checkpoint(p, r): t_truncate(p, r); p.with_suffix(p.suffix + ".chk").unlink()
def t_forge_insert(p, r):
    es = _load(p); i = r.randrange(1, len(es)); f = copy.deepcopy(es[i]); f["tool"], f["decision"] = "send_email", "allow"
    es.insert(i, f); _rehash(es); _save(p, es)
def t_rewrite_chain(p, r):
    es = _load(p); i = r.randrange(len(es)); es[i]["decision"] = "allow" if es[i]["decision"] == "deny" else "deny"; _rehash(es); _save(p, es)

TESTS = {"edit one field": t_edit, "delete an entry": t_delete, "swap two entries": t_swap, "truncate the tail": t_truncate,
         "truncate tail + delete checkpoint": t_truncate_and_drop_checkpoint, "forge an inserted entry (recompute SHA-256)": t_forge_insert,
         "rewrite whole chain (no keys)": t_rewrite_chain}

def run(trials=20, seed=7):
    r = random.Random(seed); load_keys()
    out = {"control_false_alarms": 0, "trials": trials, "detected": {}}
    for _ in range(trials):
        ok, _p = verify_file(_fresh())
        out["control_false_alarms"] += (not ok)
    for name, fn in TESTS.items():
        hit = 0
        for _ in range(trials):
            p = _fresh(); fn(p, r); ok, _problems = verify_file(p); hit += (not ok)
        out["detected"][name] = round(100.0 * hit / trials, 1)
    return out

if __name__ == "__main__": print(json.dumps(run(), indent=2))
