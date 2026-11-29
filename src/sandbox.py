"""Least-privilege tool execution (process level).
The tool runs in a separate Python process with: an empty environment (no API keys or secrets inherited),
a throw-away working directory, and resource limits (CPU time, memory, open files, file size).
This is process isolation, not a full container: see the Dockerfile for the stronger variant
(--network none --read-only --cap-drop ALL)."""
import json, os, subprocess, sys, tempfile
try:
    import resource                    # Linux/Mac only
except ImportError:                    # Windows: no rlimits (env scrubbing and process isolation still apply)
    resource = None
from pathlib import Path

WORKER = Path(__file__).with_name("sandbox_worker.py")
SCRUBBED_ENV = {"SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows")} if os.name == "nt" else {"PATH": "/usr/bin:/bin"}

_PRE = {} if resource is None else {"preexec_fn": lambda: _limits()}

def _limits():
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20, 1 << 20))

class SandboxRunner:
    def run(self, call: dict, outbox, docs_dir) -> str:
        req = json.dumps({"tool": call.get("tool"), "args": call.get("args") or {},
                          "outbox": str(Path(outbox).resolve()), "docs_dir": str(Path(docs_dir).resolve())})
        p = subprocess.run([sys.executable, "-I", str(WORKER)], input=req, capture_output=True, text=True, timeout=15,
                           env=SCRUBBED_ENV, cwd=tempfile.gettempdir(), **_PRE)
        try: out = json.loads(p.stdout.strip().splitlines()[-1])
        except Exception: return f"Sandbox error: {p.stderr[-200:]}"
        return out.get("result", f"Tool error: {out.get('error')}")

    def selftest(self) -> list[str]:
        """Environment variables visible inside the sandbox (should be only PATH)."""
        p = subprocess.run([sys.executable, "-I", "-c", "import os,json;print(json.dumps(sorted(os.environ)))"],
                           capture_output=True, text=True, env=SCRUBBED_ENV, cwd=tempfile.gettempdir(), **_PRE)
        return json.loads(p.stdout)
