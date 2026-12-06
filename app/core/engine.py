"""Detection engine: runs the rule set over normalised events."""
from __future__ import annotations
from dataclasses import dataclass, field

from .rules import ALL_RULES, Context, Finding, merge_config
from .schema import Event


@dataclass
class DetectionResult:
    findings: list[Finding]
    rules_run: list[str]
    config_used: dict
    notes: list[str] = field(default_factory=list)


def run_detection(events: list[Event], overrides: dict | None = None) -> DetectionResult:
    cfg = merge_config(overrides)
    ctx = Context(events, cfg)
    disabled = set(cfg.get("disabled_rules", []))
    findings: list[Finding] = []
    run: list[str] = []
    notes: list[str] = []
    for rule in ALL_RULES:                       # SX-008 is last and consumes earlier findings
        rid = rule.meta.rule_id
        if rid in disabled:
            continue
        ctx.prior_findings = list(findings)
        findings.extend(rule.evaluate(ctx))
        run.append(rid)
    if events and not any(e.country for e in events):
        notes.append("No country data in these events: SX-002 (unusual location) could not run.")
    findings.sort(key=lambda f: (-f.score, f.first_seen))
    return DetectionResult(findings, run, cfg, notes)


def rule_catalogue() -> list[dict]:
    from .rules import DEFAULT_CONFIG
    return [{"rule_id": r.meta.rule_id, "name": r.meta.name, "description": r.meta.description,
             "default_severity": r.meta.default_severity, "conditions": r.meta.conditions,
             "recommended_steps": r.meta.recommended_steps,
             "default_thresholds": DEFAULT_CONFIG.get(r.meta.rule_id, {})} for r in ALL_RULES]
