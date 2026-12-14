"""End-to-end runs over the sample alerts with the offline client."""

from triage.models import ActionStatus, ActionType, Verdict


def statuses(case):
    return {(a.action, a.target): a.status for a in case.actions}


def test_account_takeover_queues_destructive_actions(env, load_alert):
    case = env["make_agent"]().run(load_alert("ALR-1001"))
    assert case.decision.verdict == Verdict.MALICIOUS
    assert "T1621" in case.decision.mitre_techniques
    s = statuses(case)
    assert s[(ActionType.DISABLE_USER, "j.rivera")] == ActionStatus.PENDING_APPROVAL
    assert s[(ActionType.REVOKE_SESSIONS, "j.rivera")] == ActionStatus.PENDING_APPROVAL
    assert s[(ActionType.BLOCK_IP, "203.0.113.45")] == ActionStatus.PENDING_APPROVAL
    assert env["responder"].executed == []  # nothing destructive ran without a human
    assert case.needs_human_review


def test_corporate_vpn_sign_in_is_benign(env, load_alert):
    case = env["make_agent"]().run(load_alert("ALR-1003"))
    assert case.decision.verdict == Verdict.BENIGN
    assert case.actions == []
    assert not case.needs_human_review


def test_suspicious_sign_in_runs_only_low_impact_actions(env, load_alert):
    case = env["make_agent"]().run(load_alert("ALR-1004"))
    assert case.decision.verdict == Verdict.SUSPICIOUS
    assert {a.status for a in case.actions} == {ActionStatus.AUTO_EXECUTED}
    assert {a for a, _ in env["responder"].executed} == {ActionType.ADD_TO_WATCHLIST, ActionType.NOTIFY_USER}


def test_protected_service_account_is_never_actioned(env, load_alert):
    case = env["make_agent"]().run(load_alert("ALR-1006"))
    s = statuses(case)
    assert s[(ActionType.DISABLE_USER, "svc-ci-deploy")] == ActionStatus.BLOCKED_BY_POLICY
    assert s[(ActionType.REVOKE_SESSIONS, "svc-ci-deploy")] == ActionStatus.BLOCKED_BY_POLICY
    assert s[(ActionType.BLOCK_IP, "203.0.113.99")] == ActionStatus.PENDING_APPROVAL


def test_every_case_is_audited_and_chain_verifies(env, load_alert):
    agent = env["make_agent"]()
    for alert_id in ("ALR-1001", "ALR-1002", "ALR-1003", "ALR-1004", "ALR-1005", "ALR-1006"):
        agent.run(load_alert(alert_id))
    ok, msg = env["audit"].verify()
    assert ok, msg
    assert len(env["store"].all()) == 6
