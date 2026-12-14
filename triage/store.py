"""Case storage and the human approval queue.

Cases are JSON files under state/cases. The approval queue is every action whose
status is pending_approval. Swap this for a database or your ticketing system
(Jira, ServiceNow) when you deploy it.
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from .actions import Responder
from .audit import AuditLog
from .models import ActionRecord, ActionStatus, Case, utcnow
from .policy import IP_ACTIONS, ActionPolicy
from .report import render_markdown


class ApprovalError(RuntimeError):
    pass


class CaseStore:
    def __init__(self, state_dir: Path):
        self.cases_dir = Path(state_dir) / "cases"
        self.cases_dir.mkdir(parents=True, exist_ok=True)

    def save(self, case: Case) -> Path:
        path = self.cases_dir / f"{case.case_id}.json"
        path.write_text(case.model_dump_json(indent=2), encoding="utf-8")
        (self.cases_dir / f"{case.case_id}.md").write_text(render_markdown(case), encoding="utf-8")
        return path

    def load(self, case_id: str) -> Case:
        path = self.cases_dir / f"{case_id}.json"
        if not path.exists():
            raise FileNotFoundError(f"No case {case_id}")
        return Case.model_validate_json(path.read_text(encoding="utf-8"))

    def all(self) -> list[Case]:
        return [Case.model_validate_json(p.read_text(encoding="utf-8")) for p in sorted(self.cases_dir.glob("*.json"))]

    def pending(self) -> list[tuple[Case, ActionRecord]]:
        return [(c, a) for c in self.all() for a in c.actions if a.status == ActionStatus.PENDING_APPROVAL]

    def find_action(self, action_id: str) -> tuple[Case, ActionRecord]:
        for case in self.all():
            for action in case.actions:
                if action.action_id == action_id:
                    return case, action
        raise ApprovalError(f"No action {action_id}")


class ApprovalService:
    def __init__(self, store: CaseStore, policy: ActionPolicy, responder: Responder, audit: AuditLog):
        self.store, self.policy, self.responder, self.audit = store, policy, responder, audit

    def _check_pending(self, case: Case, action: ActionRecord) -> None:
        if action.status != ActionStatus.PENDING_APPROVAL:
            raise ApprovalError(f"Action {action.action_id} is {action.status.value}, not pending")
        if utcnow() - action.created_at > timedelta(minutes=self.policy.approval_ttl_minutes):
            action.status = ActionStatus.EXPIRED
            action.decided_at = utcnow()
            self.store.save(case)
            self.audit.append("action_expired", "system", {"case_id": case.case_id, "action_id": action.action_id})
            raise ApprovalError(f"Action {action.action_id} expired; re-triage the alert")

    def approve(self, action_id: str, approver: str) -> ActionRecord:
        approver = approver.strip()
        if not approver:
            raise ApprovalError("An approver name is required")
        case, action = self.store.find_action(action_id)
        self._check_pending(case, action)

        # Re-check protections at execution time: the policy may have changed
        # since the action was queued.
        if action.action in IP_ACTIONS:
            protected = self.policy.is_protected_ip(action.target)
        else:
            protected = self.policy.is_protected_account(action.target)
        if protected:
            action.status = ActionStatus.BLOCKED_BY_POLICY
            action.policy_notes.append("Target became protected before approval")
            self.store.save(case)
            self.audit.append("action_blocked", approver, {"case_id": case.case_id, "action_id": action_id})
            raise ApprovalError(f"{action.target} is now protected; action blocked")

        action.decided_by, action.decided_at = approver, utcnow()
        try:
            action.result = self.responder.execute(action.action, action.target)
            action.status = ActionStatus.APPROVED
        except Exception as exc:  # responder failures must be recorded, not swallowed
            action.status = ActionStatus.FAILED
            action.result = f"{type(exc).__name__}: {exc}"
        self.store.save(case)
        self.audit.append(
            "action_approved",
            approver,
            {
                "case_id": case.case_id,
                "action_id": action_id,
                "action": action.action.value,
                "target": action.target,
                "status": action.status.value,
                "result": action.result,
            },
        )
        return action

    def reject(self, action_id: str, approver: str, reason: str = "") -> ActionRecord:
        approver = approver.strip()
        if not approver:
            raise ApprovalError("An approver name is required")
        case, action = self.store.find_action(action_id)
        self._check_pending(case, action)
        action.status = ActionStatus.REJECTED
        action.decided_by, action.decided_at = approver, utcnow()
        action.result = reason or "Rejected by analyst"
        self.store.save(case)
        self.audit.append(
            "action_rejected", approver, {"case_id": case.case_id, "action_id": action_id, "reason": action.result}
        )
        return action
