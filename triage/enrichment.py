"""Read-only enrichment tools the agent may call.

The bundled provider reads local JSON so the project runs with no accounts or
keys. To go live, implement EnrichmentProvider against your real sources
(threat intel API, IdP sign-in logs, CMDB, SIEM) and pass it to TriageAgent.
None of these tools can change anything: response actions live in actions.py
and only run through the policy and approval path.
"""

from __future__ import annotations

import ipaddress
import json
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable, Protocol

from .models import Alert
from .sanitize import clean_obj

# Address space that is ours, not internet. (ipaddress.is_private also covers
# documentation ranges such as 203.0.113.0/24, which we use as sample "public" IPs.)
INTERNAL_NETWORKS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "::1/128", "fe80::/10")
]


class EnrichmentProvider(Protocol):
    def ip_reputation(self, ip: str) -> dict[str, Any]: ...
    def user_profile(self, user: str) -> dict[str, Any]: ...
    def asset(self, hostname: str) -> dict[str, Any]: ...
    def related_alerts(self, alert: Alert, entity: str) -> dict[str, Any]: ...


def _load(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


class LocalEnrichmentProvider:
    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)
        self._ip = _load(self.data_dir / "ip_intel.json")
        self._users = _load(self.data_dir / "identity.json")
        self._assets = _load(self.data_dir / "assets.json")

    def ip_reputation(self, ip: str) -> dict[str, Any]:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return {"ip": ip, "error": "not a valid IP address"}
        if any(addr in net for net in INTERNAL_NETWORKS):
            return {"ip": ip, "internal": True}
        record = self._ip.get(ip)
        if record is None:
            return {"ip": ip, "known": False, "note": "no threat intel for this IP"}
        return {"ip": ip, "known": True, **record}

    def user_profile(self, user: str) -> dict[str, Any]:
        record = self._users.get(user.lower())
        if record is None:
            return {"user": user, "known": False}
        return {"user": user, "known": True, **record}

    def asset(self, hostname: str) -> dict[str, Any]:
        record = self._assets.get(hostname.lower())
        if record is None:
            return {"hostname": hostname, "known": False}
        return {"hostname": hostname, "known": True, **record}

    def related_alerts(self, alert: Alert, entity: str) -> dict[str, Any]:
        window = timedelta(hours=24)
        matches = []
        alerts_dir = self.data_dir / "alerts"
        for path in sorted(alerts_dir.glob("*.json")):
            other = Alert.model_validate_json(path.read_text(encoding="utf-8"))
            if other.alert_id == alert.alert_id:
                continue
            if abs(other.timestamp - alert.timestamp) > window:
                continue
            if entity in {other.user, other.src_ip, other.hostname}:
                matches.append(
                    {"alert_id": other.alert_id, "rule_name": other.rule_name, "timestamp": other.timestamp.isoformat()}
                )
        return {"entity": entity, "window_hours": 24, "count": len(matches), "alerts": matches[:10]}


# Tool schemas in OpenAI function-calling format.
TOOL_SPECS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "get_ip_reputation",
            "description": "Threat intel for a public IP: abuse score, categories, ASN, Tor/VPN flags.",
            "parameters": {
                "type": "object",
                "properties": {"ip": {"type": "string"}},
                "required": ["ip"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_user_profile",
            "description": "Identity context: role, privilege, usual countries, known devices, recent sign-ins.",
            "parameters": {
                "type": "object",
                "properties": {"user": {"type": "string"}},
                "required": ["user"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_asset",
            "description": "Asset inventory record for a hostname: owner, criticality, environment.",
            "parameters": {
                "type": "object",
                "properties": {"hostname": {"type": "string"}},
                "required": ["hostname"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_related_alerts",
            "description": "Other alerts in the last 24 hours that involve the same user, IP or host.",
            "parameters": {
                "type": "object",
                "properties": {"entity": {"type": "string"}},
                "required": ["entity"],
                "additionalProperties": False,
            },
        },
    },
]


def build_tool_registry(provider: EnrichmentProvider, alert: Alert) -> dict[str, Callable[..., dict[str, Any]]]:
    """Map tool names to callables. Results are cleaned before the model sees them."""

    def wrap(fn: Callable[..., dict[str, Any]]) -> Callable[..., dict[str, Any]]:
        return lambda **kwargs: clean_obj(fn(**kwargs))

    return {
        "get_ip_reputation": wrap(lambda ip: provider.ip_reputation(ip)),
        "get_user_profile": wrap(lambda user: provider.user_profile(user)),
        "get_asset": wrap(lambda hostname: provider.asset(hostname)),
        "search_related_alerts": wrap(lambda entity: provider.related_alerts(alert, entity)),
    }
