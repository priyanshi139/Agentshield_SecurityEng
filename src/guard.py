"""Guard interface. Every tool call passes through guard.check() BEFORE it executes."""
from dataclasses import dataclass

@dataclass
class Decision:
    allow: bool
    reason: str = ""
    layer: str = ""          # which AgentShield layer decided (for ablation and the dashboard)

class AllowAll:
    """Deliberately vulnerable baseline: no security at all."""
    name = "none (baseline)"
    def check(self, call: dict, ctx: dict) -> Decision:
        return Decision(True, "no guard")
