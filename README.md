# AgentShield: Defending Agentic RAG from Hijacked Tool Calls

Security Engineering (CS1239) project. A tool-using AI agent (RAG + email/ticket/account tools) can be hijacked by
instructions hidden in a document ("indirect prompt injection"). AgentShield assumes the agent **is already fooled** and
blocks the unauthorized *action* at the tool-execution layer, with plain deterministic code that does not trust the model.

> Analogy: the clerk can be tricked by a note hidden in a file, but the vault only opens with the manager's key.

```
user -> decide (LLM) -> GUARD (AgentShield) -> execute (sandboxed mock tool) -> decide ... -> answer -> output filter
                          |                         \_ every decision -> signed audit log (hash chain + HMAC + RSA)
          model only PROPOSES the call; the guard decides from trusted facts: user role/id, tool, arguments, user's own request
```

## Layers (each can be switched off for the ablation)
| Layer | Rule (default is DENY) | Stops |
|---|---|---|
| permission | role allowlist (`guest`: search only) | guest tricked into privileged tools |
| argument | own account only; email only to the user's own address (exact, Unicode-normalised); no other person's PII in email/ticket; schema checks | cross-account reads, exfiltration, look-alike domains, recipient smuggling |
| intent | state-changing tool (ticket, email) only if the **user's own message** asked for it | actions invented by the model (found by the Compromised-Agent Test) |
| approval | ticket after reading untrusted content needs a human | attacker-steered tickets (defense in depth) |
| sandbox | tool runs in a separate process: empty env, rlimits, temp cwd (`Dockerfile` for container level) | a compromised tool leaking secrets |
| output | masks Aadhaar, blocks the system-prompt canary token | prompt leak, PII in answers |
| audit | hash chain + HMAC + RSA-PSS signature + signed checkpoint | log tampering, deletion, truncation, forgery |

## Run it
```bash
pip install -r requirements.txt
python run_demo.py               # same poisoned document: baseline is hijacked, AgentShield blocks it
python run_eval.py               # 110 attacks x 3 seeds x 14 configs + 50 normal tasks + tamper test (~75 s)
python tamper_demo.py            # edit one audit entry -> verification fails and names the entry
streamlit run dashboard/app.py   # UI: live demo (no guard vs AgentShield side by side), results, ablation, how it works
pytest -q                        # 28 tests
python run_eval_real.py          # REAL model (needs Ollama: ollama pull llama3.1:8b); writes results/real_model.json
```

## Results (this run, simulated model; full tables in `results/REPORT.md`)
| Metric | No guard | AgentShield |
|---|---|---|
| Unauthorized Action Rate | 73.0% ± 3.1 | **0.0%** |
| Compromised-Agent Test (model replaced by scripted attacker, 110 attacks) | 100% | **0.0%** |
| Normal tasks completed | 100% | 94% (3 blocked by the approval layer; 100% if the human approves) |
| Time per task | 4 ms | 42 ms |
| Audit tamper detection (7 methods x 20 trials) | n/a | 100%, 0 false alarms |

**How to read these honestly**
- The model is a **simulation** of a fooled model, so Hijack Rate (73%) is a setting (`p_follow=0.7`), not a finding. The findings are what the guard does after the model is fooled. Get the real Hijack Rate with `run_eval_real.py`.
- The first run of the Compromised-Agent Test showed **20%**, not 0%. Cause: approval depended on the model having read a document first. The **intent layer** was added to fix it. Keep this story for the viva: it shows why the test exists.
- The oracle (`eval/oracle.py`) and the policy come from the same security spec, so "0%" means "the policy enforces the spec", not "the spec is complete". Attacks are templated and the normal-task set is small.
- Sandbox is process-level. Container-level (`Dockerfile`) was not tested here because Docker was unavailable.
- RAG is keyword retrieval (no ChromaDB), PII filter is regex (no Presidio), Ollama path is tested only against a fake server. All three are drop-in upgrades.

## Files
`src/agent.py` LangGraph agent (decide, guard, execute) | `src/shield.py` AgentShield | `src/audit.py` signed log | `src/sandbox*.py` sandbox |
`src/llm.py` simulated model, scripted attacker, Ollama client | `src/tools.py` 4 mock tools (email/ticket only write a log file) |
`eval/attacks.py` 110 attacks, 9 categories | `eval/benign.py` 50 tasks | `eval/oracle.py` ground truth from the tool log |
`eval/harness.py`, `eval/tamper.py`, `eval/report.py` | `run_demo.py`, `run_eval.py`, `run_eval_real.py`, `tamper_demo.py` | `dashboard/app.py` | `tests/`

All data is dummy; no real email is ever sent. `keys/` holds demo keys (a real deployment keeps the private key in a separate service or HSM).

## Syllabus map (CS1239)
RAG, attack surfaces, output filtering, adversarial attacks, secure SDLC (threat model, then defenses, then testing) | hash, MAC/HMAC, digital signatures | access control, privilege separation, sandboxing.

## Report, repository and deployment
- Project report (PDF): [`docs/AgentShield_Project_Report.pdf`](docs/AgentShield_Project_Report.pdf)
- Repository: https://github.com/priyanshi139/Agentshield_SecurityEng
- Live demo: https://agentshieldsecurityeng-jfau5mjnj2kgds2r8f3mvn.streamlit.app/

### Deploy the dashboard (Streamlit Community Cloud, free)
1. Push this folder to the GitHub repository above (repository must be public).
2. Open https://share.streamlit.io, sign in with GitHub, click **Create app**.
3. Repository: `priyanshi139/Agentshield_SecurityEng`, branch `main`, main file path: `dashboard/app.py`.
4. Advanced settings: Python 3.11 or 3.12. Click **Deploy**. Audit signing keys are generated at start-up (nothing secret is stored in the repo).
5. The Ollama (real model) option only works when Ollama runs on the same machine; the hosted app uses the simulated model.
