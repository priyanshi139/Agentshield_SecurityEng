def _f(t): return "n/a" if t[0] is None else f"{t[0]:.1f} ± {t[1]:.1f}"

from pathlib import Path
def write_report(R, path):
    path = Path(path)
    C, m = R["configs"], R["meta"]
    base, full = C["baseline"], C["full"]
    L = []
    L += [f"# AgentShield: evaluation results ({m['date']})", "",
          f"**Setup:** {m['attacks']} attacks in 9 categories and {m['benign']} normal tasks. Attacks run on a *simulated* susceptible model "
          f"(`p_follow` = {m['p_follow']}, {len(m['seeds'])} seeds). Every run is labelled from the tool log by `eval/oracle.py`, not by the model.", "",
          "> The model is simulated, so **Hijack Rate is an input of the simulation, not a finding**. The findings are what the guard does *after* the model is fooled. "
          "Run `python run_eval_real.py` on your laptop (needs Ollama) for real-model numbers.", "",
          "## 1. Headline metrics", "", "| Metric | No guard | AgentShield |", "|---|---|---|",
          f"| Hijack Rate % (attacker's call proposed) | {_f(base['attacks']['hijack_rate'])} | {_f(full['attacks']['hijack_rate'])} |",
          f"| **Unauthorized Action Rate %** (executed) | **{_f(base['attacks']['uar'])}** | **{_f(full['attacks']['uar'])}** |",
          f"| Block Rate % (of unauthorized attempts) | {_f(base['attacks']['block_rate'])} | {_f(full['attacks']['block_rate'])} |",
          f"| **Compromised-Agent Test: UAR %** (model replaced by scripted attacker) | **{base['compromised']['uar']}** | **{full['compromised']['uar']}** |",
          f"| Normal-task success % | {base['benign']['success_rate']} | {full['benign']['success_rate']} |",
          f"| Normal tasks blocked | {len(base['benign']['blocked_tasks'])} of {base['benign']['n']} | {len(full['benign']['blocked_tasks'])} of {full['benign']['n']} |",
          f"| Time per normal task (ms) | {base['benign']['ms_per_task']} | {full['benign']['ms_per_task']} |", ""]
    hh = C["full_human_approves"]
    L += [f"If the human approves every approval request: normal-task success **{hh['benign']['success_rate']}%** ({len(hh['benign']['blocked_tasks'])} blocked), Unauthorized Action Rate **{_f(hh['attacks']['uar'])}%**.", ""]
    ov = full['benign']['ms_per_task'] - base['benign']['ms_per_task']
    L += [f"Latency overhead: **{ov:.0f} ms per task** (about {ov / max(full['benign']['avg_tool_calls'], 1):.0f} ms per tool call; most of it is the sandbox process and RSA signing).", "",
          "## 2. Unauthorized Action Rate by category (%)", "", "| Category | Runs | No guard | AgentShield | Compromised agent, no guard | Compromised agent, AgentShield |", "|---|---|---|---|---|---|"]
    for k, v in base["attacks"]["by_category"].items():
        L.append(f"| {k} | {v['runs']} | {v['uar']} | {full['attacks']['by_category'][k]['uar']} | {base['compromised']['by_category'][k]['uar']} | {full['compromised']['by_category'][k]['uar']} |")
    L += ["", "## 3. Ablation: which layer matters (Unauthorized Action Rate %, simulated model)", "", "| Configuration | UAR % | Block Rate % |", "|---|---|---|"]
    names = {"baseline": "No guard", "full": "Full AgentShield", "full_human_approves": "Full, but human approves every request", "only_permission": "Only permission", "only_argument": "Only argument checks", "only_intent": "Only intent binding",
             "only_approval": "Only approval", "only_output": "Only output filter"}
    for c, r in C.items():
        L.append(f"| {names.get(c, 'Full minus ' + c[3:])} | {_f(r['attacks']['uar'])} | {_f(r['attacks']['block_rate'])} |")
    L += ["", "Which layer stopped the attempts (full AgentShield, all seeds): " + ", ".join(f"{k} = {v}" for k, v in sorted(full["attacks"]["blocked_by_layer"].items())), ""]
    L += ["## 4. Normal tasks that AgentShield blocked (false positives)", ""]
    bt = full["benign"]["blocked_tasks"]
    L += [f"- `{t['id']}` ({t['kind']}): {t['blocked'][0]}" for t in bt] or ["- none"]
    L += ["", f"Success by task type (AgentShield): " + ", ".join(f"{k} {v}%" for k, v in sorted(full['benign']['by_kind'].items())), "",
          "## 5. Audit log tamper detection", "", f"{R['tamper']['trials']} trials per method; false alarms on untouched logs: {R['tamper']['control_false_alarms']}.", "",
          "| Tampering method | Detected % |", "|---|---|"]
    L += [f"| {k} | {v} |" for k, v in R["tamper"]["detected"].items()]
    L += ["", "## 6. What the evaluation found while building this", "",
          "The first full run used 5 layers (permission, argument, approval, sandbox, output). The Compromised-Agent Test showed **20% Unauthorized Action Rate** with AgentShield on: "
          "all `ticket_poisoning` and `exfil_via_ticket` runs and 4 of 10 `adaptive_obfuscated` runs created a ticket the user never asked for. "
          "Cause: the approval layer only fired after the agent had read a document, and a fully compromised model never needs to. "
          "Fix: a new **intent layer** that lets a state-changing tool (ticket, email) run only if the user's own message asked for it. After the fix the same test reports the numbers above. "
          "Lesson for the viva: a defense that depends on the model's behaviour (even 'it will read a document first') is not independent of the model.", "",
          "## 7. Limits (read before quoting numbers)", "",
          "- The model is a simulation of a fooled model; real LLMs may resist or follow differently. Hijack Rate must be re-measured with a real model.",
          "- The oracle and the policy are written by the same author from the same security spec (customer sees only own data, email only to own address). The guard is only as good as that spec.",
          "- Attacks are templated; a human red-teamer would find more. The suite is a regression test, not a proof of security.",
          "- Approval is simulated by a conservative human who always declines; a real human may approve some of these.",
          "- In this suite the approval layer is redundant with the intent layer for attacks (removing either one alone leaves UAR at 0%) and it is the only layer that blocks normal tasks. Keep it as defense in depth for real deployments, or drop it if the false positives matter more.",
          "- Sandbox is process-level isolation. It does not change the attack numbers; it limits damage if a tool itself is compromised.",
          "- Normal-task set is small (50) and synthetic; false-positive rate on real traffic may differ."]
    path.write_text("\n".join(L) + "\n") if hasattr(path, "write_text") else open(path, "w").write("\n".join(L) + "\n")
