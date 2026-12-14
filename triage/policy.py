"""Action policy: the only path from a model recommendation to a real change.

The model can recommend anything. Policy decides what happens to each
recommendation, using rules the model cannot see or influence:

1. Only known action types, and at most max_actions_per_case per case.
2. Targets must be grounded: a user action may target only the alert's user,
   and block_ip only the alert's source IP. A model steered by injected text
   cannot point an action at some other account.
3. Protected accounts and IP ranges are never touched by automation.
4. Destructive actions are refused on a benign verdict, and every action is
   refused below the confidence floor.
5. Low-impact actions may run automatically; everything else waits for a
   human. If prompt injection is suspected, everything waits for a human.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .models import ActionStatus, ActionType, Alert, ProposedAction, TriageDecision, Verdict

USER_ACTIONS = {ActionType.ADD_TO_WATCHLIST, ActionType.NOTIFY_USER, ActionType.REVOKE_SESSIONS, ActionType.DISABLE_USER}
IP_ACTIONS = {ActionType.BLOCK_IP}
DESTRUCTIVE = {ActionType.REVOKE_SESSIONS, ActionType.DISABLE_USER, ActionType.BLOCK_IP}


@dataclass
class ActionPolicy:
    min_confidence_for_actions: float = 0.6
    auto_execute: set[ActionType] = field(default_factory=lambda: {ActionType.ADD_TO_WATCHLIST, ActionType.NOTIFY_USER})
    require_approval: set[ActionType] = field(default_factory=lambda: set(DESTRUCTIVE))
    approval_ttl_minutes: int = 240
    max_actions_per_case: int = 3
    protected_accounts: set[str] = field(default_factory=set)
    protected_ip_ranges: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)

    @classmethod
    def from_yaml(cls, path: Path) -> "ActionPolicy":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        auto = {ActionType(a) for a in data.get("auto_execute", [])}
        approval = {ActionType(a) for a in data.get("require_approval", [])}
        overlap = auto & approval
        if overlap:
            raise ValueError(f"Actions listed as both auto and approval: {sorted(a.value for a in overlap)}")
        risky_auto = auto & DESTRUCTIVE
        if risky_auto:
            raise ValueError(f"Destructive actions cannot be auto-executed: {sorted(a.value for a in risky_auto)}")
        return cls(
            min_confidence_for_actions=float(data.get("min_confidence_for_actions", 0.6)),
            auto_execute=auto,
            require_approval=approval,
            approval_ttl_minutes=int(data.get("approval_ttl_minutes", 240)),
            max_actions_per_case=int(data.get("max_actions_per_case", 3)),
            protected_accounts={a.lower() for a in data.get("protected_accounts", [])},
            protected_ip_ranges=[ipaddress.ip_network(r) for r in data.get("protected_ip_ranges", [])],
        )

    def is_protected_account(self, user: str) -> bool:
        return user.lower() in self.protected_accounts

    def is_protected_ip(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in self.protected_ip_ranges)

    def evaluate(
        self,
        proposed: ProposedAction,
        index: int,
        alert: Alert,
        decision: TriageDecision,
        injection_suspected: bool,
    ) -> tuple[ActionStatus, list[str]]:
        """Return the status this action should get, and why."""
        notes: list[str] = []
        action, target = proposed.action, proposed.target.strip()

        if index >= self.max_actions_per_case:
            return ActionStatus.BLOCKED_BY_POLICY, [f"Exceeds max_actions_per_case ({self.max_actions_per_case})"]

        if action not in self.auto_execute and action not in self.require_approval:
            return ActionStatus.BLOCKED_BY_POLICY, [f"Action {action.value} is not enabled in policy"]

        # Grounding: the target must be an entity from this alert.
        if action in USER_ACTIONS:
            if not alert.user or target.lower() != alert.user.lower():
                return ActionStatus.BLOCKED_BY_POLICY, [f"Target {target!r} is not the user on this alert"]
            if self.is_protected_account(target):
                return ActionStatus.BLOCKED_BY_POLICY, [f"{target} is a protected account; automation may not act on it"]
        elif action in IP_ACTIONS:
            if not alert.src_ip or target != alert.src_ip:
                return ActionStatus.BLOCKED_BY_POLICY, [f"Target {target!r} is not the source IP on this alert"]
            try:
                if self.is_protected_ip(target):
                    return ActionStatus.BLOCKED_BY_POLICY, [f"{target} is in a protected IP range"]
            except ValueError:
                return ActionStatus.BLOCKED_BY_POLICY, [f"{target!r} is not a valid IP address"]

        if action in DESTRUCTIVE and decision.verdict == Verdict.BENIGN:
            return ActionStatus.BLOCKED_BY_POLICY, ["Destructive action recommended on a benign verdict"]

        if decision.confidence < self.min_confidence_for_actions:
            return ActionStatus.BLOCKED_BY_POLICY, [
                f"Confidence {decision.confidence:.2f} is below the floor ({self.min_confidence_for_actions}); analyst must decide"
            ]

        if injection_suspected:
            notes.append("Prompt injection suspected in alert content; human approval required")
            return ActionStatus.PENDING_APPROVAL, notes

        if action in self.auto_execute:
            return ActionStatus.AUTO_EXECUTED, ["Low-impact action allowed to run automatically"]
        return ActionStatus.PENDING_APPROVAL, ["Requires analyst approval"]
