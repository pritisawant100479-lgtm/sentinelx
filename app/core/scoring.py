"""Transparent additive risk scoring.

score = clamp( base points for the rule + sum(contextual modifiers), 0, 100 )

Every point added is recorded with a human-readable reason, so the analyst can
see exactly how a number was reached. The score is a *prioritisation aid*. It is
NOT a probability that an account has been compromised.
"""
from __future__ import annotations

SEVERITY_BANDS = [(75, "critical"), (50, "high"), (25, "medium"), (0, "low")]

SCORING_EXPLANATION = """\
How SentinelX scores an alert
-----------------------------
1. Each detection rule starts with a BASE score that reflects how risky the
   behaviour is on its own (for example 30 for repeated failed logins).
2. Context modifiers add points when extra risk indicators are present:
   larger volume than the threshold, a privileged account, out-of-hours
   activity, a successful login after failures, follow-up sensitive actions.
3. The total is capped at 100. Severity bands:
   0-24 Low | 25-49 Medium | 50-74 High | 75-100 Critical.
4. The SX-008 correlation rule scores 20 + 10 per additional distinct rule that
   fired for the same user (max +40) + 20% of the highest contributing score.

Limits: scores rank alerts for triage. They are heuristic, depend on
configurable thresholds, and are not a probability of compromise. A low score
does not prove safety and a high score does not prove an attack.
"""


def severity_for(score: int) -> str:
    for floor, name in SEVERITY_BANDS:
        if score >= floor:
            return name
    return "low"


class ScoreBuilder:
    def __init__(self, base: int, reason: str):
        self.items: list[dict] = [{"factor": "Base score", "points": int(base), "reason": reason}]

    def add(self, points: int, factor: str, reason: str) -> "ScoreBuilder":
        if points:
            self.items.append({"factor": factor, "points": int(points), "reason": reason})
        return self

    @property
    def raw_total(self) -> int:
        return sum(i["points"] for i in self.items)

    @property
    def total(self) -> int:
        return max(0, min(100, self.raw_total))

    def breakdown(self) -> list[dict]:
        out = list(self.items)
        if self.raw_total > 100:
            out.append({"factor": "Cap", "points": 100 - self.raw_total,
                        "reason": f"Total {self.raw_total} capped at 100"})
        return out
