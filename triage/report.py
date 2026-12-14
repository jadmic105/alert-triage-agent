"""Markdown case summary, suitable for pasting into a ticket."""

from __future__ import annotations

from .models import Case


def render_markdown(case: Case) -> str:
    a, d = case.alert, case.decision
    lines = [
        f"# {case.case_id}",
        "",
        f"**Alert:** {a.rule_name} (`{a.alert_id}`, {a.source}) at {a.timestamp.isoformat()}",
        "**Entities:** " + " · ".join(f"{k} `{v}`" for k, v in (("user", a.user), ("IP", a.src_ip), ("host", a.hostname), ("country", a.country)) if v),
        f"**Model:** {case.model} · {case.agent_steps} agent step(s)",
        "",
    ]
    if d:
        lines += [
            f"## Verdict: {d.verdict.value.upper()} · severity {d.severity.value} · confidence {d.confidence:.0%}",
            "",
            d.summary,
            "",
            "### Evidence",
            *[f"- {e}" for e in d.evidence],
            "",
        ]
        if d.mitre_techniques:
            lines += ["**MITRE ATT&CK:** " + ", ".join(d.mitre_techniques), ""]
    if case.needs_human_review:
        lines += ["### Needs analyst review", *[f"- {r}" for r in case.review_reasons], ""]
    if case.actions:
        lines += ["### Actions", "", "| ID | Action | Target | Status | Notes |", "|---|---|---|---|---|"]
        for act in case.actions:
            notes = "; ".join(act.policy_notes + ([act.result] if act.result else [])).replace("|", "\\|")
            target = act.target.replace("|", "\\|").replace("`", "'")
            lines.append(f"| `{act.action_id}` | {act.action.value} | `{target}` | {act.status.value} | {notes} |")
        lines.append("")
    return "\n".join(lines)
