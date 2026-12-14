"""Response actions.

DryRunResponder is the default: it records what it would have done. To act for
real, implement Responder for your stack (Microsoft Graph for Entra ID, the Okta
API, AWS WAF IP sets, a firewall API) and give the service identity only the
permissions those calls need.
"""

from __future__ import annotations

from typing import Protocol

from .models import ActionType


class Responder(Protocol):
    def execute(self, action: ActionType, target: str) -> str: ...


class DryRunResponder:
    DESCRIPTIONS = {
        ActionType.ADD_TO_WATCHLIST: "add {t} to the high-risk watchlist for 7 days",
        ActionType.NOTIFY_USER: "send {t} a 'was this you?' sign-in confirmation",
        ActionType.REVOKE_SESSIONS: "revoke all refresh tokens and sessions for {t}",
        ActionType.DISABLE_USER: "disable sign-in for {t} in the identity provider",
        ActionType.BLOCK_IP: "add {t}/32 to the edge block list",
    }

    def __init__(self) -> None:
        self.executed: list[tuple[ActionType, str]] = []

    def execute(self, action: ActionType, target: str) -> str:
        self.executed.append((action, target))
        return "DRY RUN: would " + self.DESCRIPTIONS[action].format(t=target)
