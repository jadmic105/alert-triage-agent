"""Command line interface.

  python -m triage run data/alerts --offline
  python -m triage queue
  python -m triage approve ACT-1234abcd --approver "m.afolayan"
  python -m triage reject  ACT-1234abcd --approver "m.afolayan" --reason "user confirmed travel"
  python -m triage show CASE-...
  python -m triage verify-audit
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .actions import DryRunResponder
from .agent import TriageAgent
from .audit import AuditLog
from .enrichment import LocalEnrichmentProvider
from .llm import LLMError, OpenAICompatibleClient, RuleBasedClient
from .models import Alert
from .policy import ActionPolicy
from .store import ApprovalError, ApprovalService, CaseStore

ROOT = Path(__file__).resolve().parent.parent


def _common(args: argparse.Namespace) -> tuple[ActionPolicy, CaseStore, AuditLog]:
    policy = ActionPolicy.from_yaml(Path(args.policy))
    state = Path(args.state)
    return policy, CaseStore(state), AuditLog(state / "audit.jsonl")


def _alert_files(target: Path) -> list[Path]:
    return sorted(target.glob("*.json")) if target.is_dir() else [target]


def cmd_run(args: argparse.Namespace) -> int:
    policy, store, audit = _common(args)
    try:
        llm = RuleBasedClient() if args.offline else OpenAICompatibleClient()
    except LLMError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    agent = TriageAgent(llm, LocalEnrichmentProvider(Path(args.data)), policy, DryRunResponder(), audit, store)
    for path in _alert_files(Path(args.alerts)):
        alert = Alert.model_validate_json(path.read_text(encoding="utf-8"))
        case = agent.run(alert)
        d = case.decision
        flag = "REVIEW" if case.needs_human_review else "closed"
        print(f"{case.case_id}  {d.verdict.value:<10} {d.severity.value:<8} conf={d.confidence:.2f}  [{flag}]")
        for a in case.actions:
            print(f"    {a.action_id}  {a.action.value:<16} {a.target:<24} {a.status.value}")
        if case.injection_suspected:
            print("    ! prompt injection suspected in alert content")
    return 0


def cmd_queue(args: argparse.Namespace) -> int:
    _, store, _ = _common(args)
    pending = store.pending()
    if not pending:
        print("Approval queue is empty.")
        return 0
    for case, a in pending:
        print(f"{a.action_id}  {a.action.value:<16} {a.target:<24} case={case.case_id}  verdict={case.decision.verdict.value}")
        print(f"    why: {a.reason}")
    return 0


def cmd_decide(args: argparse.Namespace) -> int:
    policy, store, audit = _common(args)
    svc = ApprovalService(store, policy, DryRunResponder(), audit)
    try:
        if args.command == "approve":
            rec = svc.approve(args.action_id, args.approver)
        else:
            rec = svc.reject(args.action_id, args.approver, args.reason or "")
    except ApprovalError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"{rec.action_id} -> {rec.status.value}: {rec.result}")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    _, store, _ = _common(args)
    md = store.cases_dir / f"{args.case_id}.md"
    if not md.exists():
        print(f"error: no case {args.case_id}", file=sys.stderr)
        return 1
    print(md.read_text(encoding="utf-8"))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    _, _, audit = _common(args)
    ok, msg = audit.verify()
    print(msg)
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="triage", description="Agentic alert triage with human approval")
    parser.add_argument("--policy", default=str(ROOT / "config" / "policy.yaml"))
    parser.add_argument("--state", default=str(ROOT / "state"))
    parser.add_argument("--data", default=str(ROOT / "data"))
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("run", help="Triage an alert file or a folder of alerts")
    p.add_argument("alerts")
    p.add_argument("--offline", action="store_true", help="Use the rule-based client (no API key needed)")
    p.set_defaults(func=cmd_run)

    sub.add_parser("queue", help="List actions waiting for approval").set_defaults(func=cmd_queue)

    for name in ("approve", "reject"):
        p = sub.add_parser(name, help=f"{name.capitalize()} a pending action")
        p.add_argument("action_id")
        p.add_argument("--approver", required=True)
        if name == "reject":
            p.add_argument("--reason")
        p.set_defaults(func=cmd_decide)

    p = sub.add_parser("show", help="Print a case summary")
    p.add_argument("case_id")
    p.set_defaults(func=cmd_show)

    sub.add_parser("verify-audit", help="Check the audit log hash chain").set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    return args.func(args)
