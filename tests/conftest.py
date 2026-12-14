from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from triage.actions import DryRunResponder
from triage.agent import TriageAgent
from triage.audit import AuditLog
from triage.enrichment import LocalEnrichmentProvider
from triage.llm import RuleBasedClient
from triage.models import Alert
from triage.policy import ActionPolicy
from triage.store import ApprovalService, CaseStore

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    dst = tmp_path / "data"
    shutil.copytree(ROOT / "data", dst)
    return dst


@pytest.fixture
def policy() -> ActionPolicy:
    return ActionPolicy.from_yaml(ROOT / "config" / "policy.yaml")


@pytest.fixture
def env(tmp_path: Path, data_dir: Path, policy: ActionPolicy):
    state = tmp_path / "state"
    store = CaseStore(state)
    audit = AuditLog(state / "audit.jsonl")
    responder = DryRunResponder()
    provider = LocalEnrichmentProvider(data_dir)

    def make_agent(llm=None) -> TriageAgent:
        return TriageAgent(llm or RuleBasedClient(), provider, policy, responder, audit, store)

    approvals = ApprovalService(store, policy, responder, audit)
    return {"store": store, "audit": audit, "responder": responder, "make_agent": make_agent, "approvals": approvals}


@pytest.fixture
def load_alert(data_dir: Path):
    def _load(alert_id: str) -> Alert:
        return Alert.model_validate_json((data_dir / "alerts" / f"{alert_id.lower()}.json").read_text())

    return _load
