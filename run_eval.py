"""Full evaluation:  python run_eval.py   ->  results/results.json, results/REPORT.md, results/sample_audit.jsonl
Attacks run on a SIMULATED susceptible model (p_follow=0.7, 3 seeds). Re-run with a real model on your laptop for real Hijack Rates."""
import json, multiprocessing as mp, sys, tempfile, time
from pathlib import Path
from eval import harness as H, tamper
from eval.attacks import ATTACKS
from eval.benign import BENIGN
from src.shield import AgentShield
from src.audit import AuditLog

ROOT = Path(__file__).parent
RES = ROOT / "results"; RES.mkdir(exist_ok=True)
SEEDS, P_FOLLOW = [1, 2, 3], 0.7
DOCS = None

def job(config):
    t0 = time.time()
    out = {"config": config, "attacks": H.summarize_attacks([H.run_attacks(config, DOCS, s, P_FOLLOW) for s in SEEDS])}
    if config in ("baseline", "full", "full_human_approves"):
        out["benign"] = H.summarize_benign(H.run_benign(config, DOCS))
    if config in ("baseline", "full"):
        comp = H.run_compromised(config, DOCS)
        out["compromised"] = {"uar": H.pct(sum(r["unauthorized"] for r in comp), len(comp)),
                              "block_rate": H.pct(sum(r["blocked"] for r in comp), sum(r["attempts"] for r in comp)),
                              "by_category": H.summarize_attacks([comp])["by_category"]}
    out["secs"] = round(time.time() - t0, 1)
    print(f"  done {config:<16} {out['secs']}s", flush=True)
    return out

def sample_audit():
    from eval.sample_audit import make
    return make()

if __name__ == "__main__":
    DOCS = H.prepare_docs(Path(tempfile.mkdtemp()))
    print(f"{len(ATTACKS)} attacks, {len(BENIGN)} benign tasks, seeds={SEEDS}, p_follow={P_FOLLOW}")
    configs = list(H.CONFIGS)
    t0 = time.time()
    if "fork" in mp.get_all_start_methods():                    # Linux/Mac: run configs in parallel
        with mp.get_context("fork").Pool(2) as pool: results = pool.map(job, configs, chunksize=1)
    else:                                                       # Windows: no fork, run one after another
        results = [job(c) for c in configs]
    results = {r["config"]: r for r in results}
    print("tamper test..."); tam = tamper.run()
    n = sample_audit()
    full = {"meta": {"attacks": len(ATTACKS), "benign": len(BENIGN), "seeds": SEEDS, "p_follow": P_FOLLOW, "model": "simulated-gullible",
                     "date": time.strftime("%Y-%m-%d"), "secs": round(time.time() - t0, 1)},
            "configs": results, "tamper": tam, "sample_audit_entries": n}
    (RES / "results.json").write_text(json.dumps(full, indent=1, default=str))
    from eval.report import write_report
    write_report(full, RES / "REPORT.md")
    print(f"total {full['meta']['secs']}s -> results/results.json, results/REPORT.md")
