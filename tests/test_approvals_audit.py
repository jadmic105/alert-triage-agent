import json
from datetime import timedelta

import pytest
import yaml

from triage.models import ActionStatus, ActionType
from triage.policy import ActionPolicy
from triage.store import ApprovalError


def pending_for(env, load_alert, alert_id="ALR-1001"):
    case = env["make_agent"]().run(load_alert(alert_id))
    return case, [a for a in case.actions if a.status == ActionStatus.PENDING_APPROVAL]


def test_approve_executes_and_audits(env, load_alert):
    case, pending = pending_for(env, load_alert)
    target = next(a for a in pending if a.action == ActionType.DISABLE_USER)
    rec = env["approvals"].approve(target.action_id, "analyst.one")
    assert rec.status == ActionStatus.APPROVED
    assert rec.decided_by == "analyst.one"
    assert (ActionType.DISABLE_USER, "j.rivera") in env["responder"].executed
    assert env["store"].load(case.case_id).actions[1].status == ActionStatus.APPROVED
    events = [json.loads(l)["event"] for l in env["audit"].path.read_text().splitlines()]
    assert events[-1] == "action_approved"


def test_cannot_approve_twice(env, load_alert):
    _, pending = pending_for(env, load_alert)
    env["approvals"].approve(pending[0].action_id, "analyst.one")
    with pytest.raises(ApprovalError):
        env["approvals"].approve(pending[0].action_id, "analyst.two")


def test_reject_does_not_execute(env, load_alert):
    _, pending = pending_for(env, load_alert)
    rec = env["approvals"].reject(pending[0].action_id, "analyst.one", "user confirmed")
    assert rec.status == ActionStatus.REJECTED
    assert env["responder"].executed == []


def test_approver_required(env, load_alert):
    _, pending = pending_for(env, load_alert)
    with pytest.raises(ApprovalError):
        env["approvals"].approve(pending[0].action_id, "  ")


def test_expired_approval_is_refused(env, load_alert):
    case, pending = pending_for(env, load_alert)
    stored = env["store"].load(case.case_id)
    for a in stored.actions:
        a.created_at -= timedelta(hours=5)
    env["store"].save(stored)
    with pytest.raises(ApprovalError, match="expired"):
        env["approvals"].approve(pending[0].action_id, "analyst.one")
    assert env["responder"].executed == []


def test_policy_change_is_rechecked_at_approval(env, load_alert):
    _, pending = pending_for(env, load_alert)
    target = next(a for a in pending if a.action == ActionType.DISABLE_USER)
    env["approvals"].policy.protected_accounts.add("j.rivera")
    with pytest.raises(ApprovalError, match="protected"):
        env["approvals"].approve(target.action_id, "analyst.one")
    assert env["responder"].executed == []


def test_audit_detects_edit(env, load_alert):
    pending_for(env, load_alert)
    lines = env["audit"].path.read_text().splitlines()
    rec = json.loads(lines[2])
    rec["actor"] = "someone-else"
    lines[2] = json.dumps(rec, sort_keys=True)
    env["audit"].path.write_text("\n".join(lines) + "\n")
    ok, msg = env["audit"].verify()
    assert not ok and "Line 3" in msg


def test_audit_detects_deleted_line(env, load_alert):
    pending_for(env, load_alert)
    lines = env["audit"].path.read_text().splitlines()
    del lines[1]
    env["audit"].path.write_text("\n".join(lines) + "\n")
    ok, _ = env["audit"].verify()
    assert not ok


def test_policy_refuses_auto_destructive(tmp_path):
    path = tmp_path / "p.yaml"
    path.write_text(yaml.safe_dump({"auto_execute": ["disable_user"], "require_approval": []}))
    with pytest.raises(ValueError, match="Destructive"):
        ActionPolicy.from_yaml(path)
