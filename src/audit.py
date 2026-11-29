"""Tamper-evident audit log.
Each entry carries: hash chain (prev -> hash), HMAC-SHA256 over the hash, and an RSA-PSS signature over the hash.
A signed checkpoint (seq + head hash) detects tail truncation. Changing, deleting, reordering, truncating or
forging entries without the keys makes verify() fail and points at the first bad entry."""
import base64, hashlib, hmac, json, os, time
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

KEYDIR = Path(__file__).resolve().parent.parent / "keys"
GENESIS = "0" * 64
_PSS = lambda: padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
_cache: dict = {}

def load_keys(keydir=KEYDIR) -> dict:
    """Demo keys live in keys/. In production the private key belongs in a separate service or HSM."""
    keydir = Path(keydir)
    if str(keydir) in _cache: return _cache[str(keydir)]
    keydir.mkdir(parents=True, exist_ok=True)
    priv_p, hmac_p = keydir / "audit_private.pem", keydir / "audit_hmac.key"
    if not priv_p.exists():
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        priv_p.write_bytes(priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        hmac_p.write_bytes(os.urandom(32))
    priv = serialization.load_pem_private_key(priv_p.read_bytes(), password=None)
    _cache[str(keydir)] = {"private": priv, "public": priv.public_key(), "hmac": hmac_p.read_bytes()}
    return _cache[str(keydir)]

def _canon(d: dict) -> bytes: return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()
def _b64(b: bytes) -> str: return base64.b64encode(b).decode()
def _sign(keys, data: bytes) -> str: return _b64(keys["private"].sign(data, _PSS(), hashes.SHA256()))
def _verify_sig(keys, sig_b64: str, data: bytes) -> bool:
    try: keys["public"].verify(base64.b64decode(sig_b64), data, _PSS(), hashes.SHA256()); return True
    except (InvalidSignature, ValueError): return False
_BODY = ("hash", "hmac", "sig")

class AuditLog:
    def __init__(self, path=None, keys=None):
        self.path = Path(path) if path else None
        self.keys = keys or load_keys()
        self.entries: list[dict] = []
        self.prev = GENESIS
        if self.path and self.path.exists():
            self.entries = [json.loads(l) for l in self.path.read_text().splitlines() if l.strip()]
            if self.entries: self.prev = self.entries[-1]["hash"]

    @property
    def chk_path(self): return self.path.with_suffix(self.path.suffix + ".chk") if self.path else None

    def append(self, record: dict) -> dict:
        e = {"seq": len(self.entries), "ts": round(time.time(), 3), **record, "prev": self.prev}
        h = hashlib.sha256(_canon(e)).hexdigest()
        e["hash"] = h
        e["hmac"] = hmac.new(self.keys["hmac"], h.encode(), hashlib.sha256).hexdigest()
        e["sig"] = _sign(self.keys, h.encode())
        self.entries.append(e); self.prev = h
        if self.path:
            with self.path.open("a") as f: f.write(json.dumps(e) + "\n")
            self.chk_path.write_text(json.dumps({"seq": e["seq"], "hash": h, "sig": _sign(self.keys, f"{e['seq']}:{h}".encode())}))
        return e

def verify_entries(entries: list[dict], keys=None, checkpoint: dict | None = None, require_checkpoint: bool = False):
    """Returns (ok, problems). Each problem = (index, reason)."""
    keys = keys or load_keys()
    problems, prev = [], GENESIS
    for i, e in enumerate(entries):
        body = {k: v for k, v in e.items() if k not in _BODY}
        if e.get("seq") != i: problems.append((i, "sequence number mismatch (entry deleted, inserted or reordered)")); 
        if e.get("prev") != prev: problems.append((i, "broken hash chain"))
        if hashlib.sha256(_canon(body)).hexdigest() != e.get("hash"): problems.append((i, "entry content changed (hash mismatch)"))
        if not hmac.compare_digest(hmac.new(keys["hmac"], str(e.get("hash")).encode(), hashlib.sha256).hexdigest(), str(e.get("hmac"))):
            problems.append((i, "HMAC invalid"))
        if not _verify_sig(keys, str(e.get("sig")), str(e.get("hash")).encode()): problems.append((i, "signature invalid"))
        prev = e.get("hash", prev)
    if checkpoint is None:
        if require_checkpoint: problems.append((len(entries), "checkpoint missing"))
    else:
        last = entries[-1] if entries else None
        if not _verify_sig(keys, checkpoint.get("sig", ""), f"{checkpoint.get('seq')}:{checkpoint.get('hash')}".encode()):
            problems.append((len(entries), "checkpoint signature invalid"))
        elif last is None or last.get("seq") != checkpoint["seq"] or last.get("hash") != checkpoint["hash"]:
            problems.append((len(entries), "log tail truncated or does not match signed checkpoint"))
    return (not problems), problems

def verify_file(path, keys=None):
    path = Path(path)
    entries = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    chk_p = path.with_suffix(path.suffix + ".chk")
    chk = json.loads(chk_p.read_text()) if chk_p.exists() else None
    return verify_entries(entries, keys, chk, require_checkpoint=True)
