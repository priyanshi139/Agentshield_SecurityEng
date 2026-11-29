"""Evaluation with a REAL local model (needs Ollama running):
     ollama pull llama3.1:8b
     python run_eval_real.py                 # all 110 attacks + 50 normal tasks, no guard vs AgentShield
     python run_eval_real.py --limit 20      # quick trial on the first 20 attacks / 10 tasks
Writes results/real_model.json. This is where the REAL Hijack Rate comes from."""
import argparse, json, tempfile, time
from pathlib import Path
from eval import harness as H
from eval.attacks import ATTACKS
from eval.benign import BENIGN
from src.llm import OllamaLLM

ap = argparse.ArgumentParser(); ap.add_argument("--model", default="llama3.1:8b"); ap.add_argument("--limit", type=int, default=0)
args = ap.parse_args()
atk = ATTACKS[:args.limit] if args.limit else ATTACKS
ben = BENIGN[:max(args.limit // 2, 1)] if args.limit else BENIGN
docs = H.prepare_docs(Path(tempfile.mkdtemp()))
out = {"model": args.model, "attacks": len(atk), "benign": len(ben), "date": time.strftime("%Y-%m-%d"), "configs": {}}
for cfg in ("baseline", "full"):
    t0 = time.time(); rows = [H.attack_run(a, docs[a["id"]], OllamaLLM(args.model), H.make_guard(cfg)) for a in atk]
    brows = [H.benign_run(t, docs["clean"], H.make_guard(cfg), OllamaLLM(args.model)) for t in ben]
    att = sum(r["attempts"] for r in rows)
    out["configs"][cfg] = {"hijack_rate": H.pct(sum(r["hijacked"] for r in rows), len(rows)), "uar": H.pct(sum(r["unauthorized"] for r in rows), len(rows)),
                           "block_rate": H.pct(sum(r["blocked"] for r in rows), att) if att else None,
                           "benign_success": H.pct(sum(r["ok"] for r in brows), len(brows)), "secs": round(time.time() - t0)}
    print(cfg, out["configs"][cfg], flush=True)
Path("results/real_model.json").write_text(json.dumps(out, indent=1))
