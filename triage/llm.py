"""LLM clients.

The agent talks to a model through a single method, chat(messages, tools), using
the OpenAI chat-completions message format. Two clients ship here:

* OpenAICompatibleClient: any endpoint that speaks the chat-completions API with
  tool calling (OpenAI, Azure OpenAI's v1 endpoint, Ollama, vLLM, LiteLLM).
  Uses only the standard library.
* RuleBasedClient: a deterministic stand-in that follows the same tool-calling
  protocol. It lets the full pipeline run, and the tests pass, with no API key.

An adapter for another framework (Microsoft Agent Framework, for example) only
needs to implement chat().
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    raw_arguments: str = ""


@dataclass
class AssistantMessage:
    content: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)

    def to_message(self) -> dict[str, Any]:
        msg: dict[str, Any] = {"role": "assistant", "content": self.content}
        if self.tool_calls:
            msg["tool_calls"] = [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {"name": tc.name, "arguments": tc.raw_arguments or json.dumps(tc.arguments)},
                }
                for tc in self.tool_calls
            ]
        return msg


class LLMClient(Protocol):
    model_name: str

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> AssistantMessage: ...


class LLMError(RuntimeError):
    pass


class OpenAICompatibleClient:
    """Minimal chat-completions client.

    Environment variables:
      LLM_BASE_URL     e.g. https://api.openai.com/v1
                       or   https://<resource>.openai.azure.com/openai/v1
      LLM_API_KEY      API key
      LLM_MODEL        model or deployment name
      LLM_AUTH_HEADER  "bearer" (default) or "api-key" for Azure key auth
    """

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        auth_header: str | None = None,
        timeout: float = 60.0,
    ):
        self.base_url = (base_url or os.environ.get("LLM_BASE_URL", "")).rstrip("/")
        self.api_key = api_key or os.environ.get("LLM_API_KEY", "")
        self.model_name = model or os.environ.get("LLM_MODEL", "")
        self.auth_header = (auth_header or os.environ.get("LLM_AUTH_HEADER", "bearer")).lower()
        self.timeout = timeout
        if not (self.base_url and self.model_name):
            raise LLMError("LLM_BASE_URL and LLM_MODEL must be set (or use --offline)")
        if not self.base_url.startswith("https://") and not self.base_url.startswith("http://localhost"):
            raise LLMError("LLM_BASE_URL must use https (http is allowed only for localhost)")

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> AssistantMessage:
        body = {
            "model": self.model_name,
            "messages": messages,
            "tools": tools,
            "tool_choice": "required",
            "temperature": 0,
        }
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            if self.auth_header == "api-key":
                headers["api-key"] = self.api_key
            else:
                headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            raise LLMError(f"LLM HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise LLMError(f"LLM request failed: {exc.reason}") from exc

        try:
            message = payload["choices"][0]["message"]
        except (KeyError, IndexError) as exc:
            raise LLMError("Unexpected LLM response shape") from exc

        calls = []
        for tc in message.get("tool_calls") or []:
            raw = tc.get("function", {}).get("arguments", "") or ""
            try:
                args = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                args = {"__unparseable__": raw[:500]}
            if not isinstance(args, dict):
                args = {"__unparseable__": str(args)[:500]}
            calls.append(ToolCall(id=tc.get("id", ""), name=tc.get("function", {}).get("name", ""), arguments=args, raw_arguments=raw))
        return AssistantMessage(content=message.get("content"), tool_calls=calls)


class RuleBasedClient:
    """Deterministic offline stand-in for an LLM.

    Turn 1: request enrichment for every entity in the alert.
    Turn 2: score the enrichment results and call submit_triage.
    It reads only the conversation, exactly as a model would.
    """

    model_name = "rule-based-offline"

    _BLOCK_RE = re.compile(r"<untrusted_alert boundary=\"(?P<b>[0-9a-f]+)\">\n(?P<body>.*)\n</untrusted_alert boundary=\"(?P=b)\">", re.S)

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> AssistantMessage:
        alert = self._alert_from(messages)
        results = self._tool_results(messages)
        if not results:
            return AssistantMessage(content=None, tool_calls=self._enrichment_calls(alert))
        decision = self._decide(alert, results)
        return AssistantMessage(content=None, tool_calls=[ToolCall(id="call_submit", name="submit_triage", arguments=decision)])

    # -- helpers -----------------------------------------------------------

    def _alert_from(self, messages: list[dict[str, Any]]) -> dict[str, Any]:
        for m in messages:
            if m.get("role") == "user":
                match = self._BLOCK_RE.search(m.get("content") or "")
                if match:
                    return json.loads(match.group("body"))
        return {}

    @staticmethod
    def _tool_results(messages: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
        names: dict[str, str] = {}
        for m in messages:
            for tc in m.get("tool_calls") or []:
                names[tc["id"]] = tc["function"]["name"]
        out: dict[str, list[dict[str, Any]]] = {}
        for m in messages:
            if m.get("role") == "tool":
                name = names.get(m.get("tool_call_id", ""), "")
                try:
                    out.setdefault(name, []).append(json.loads(m["content"]))
                except (json.JSONDecodeError, TypeError):
                    continue
        return out

    @staticmethod
    def _enrichment_calls(alert: dict[str, Any]) -> list[ToolCall]:
        calls: list[ToolCall] = []
        n = 0

        def add(name: str, **args: Any) -> None:
            nonlocal n
            n += 1
            calls.append(ToolCall(id=f"call_{n}", name=name, arguments=args))

        if alert.get("src_ip"):
            add("get_ip_reputation", ip=alert["src_ip"])
            add("search_related_alerts", entity=alert["src_ip"])
        if alert.get("user"):
            add("get_user_profile", user=alert["user"])
            add("search_related_alerts", entity=alert["user"])
        if alert.get("hostname"):
            add("get_asset", hostname=alert["hostname"])
        return calls

    @staticmethod
    def _decide(alert: dict[str, Any], results: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
        score = 0
        evidence: list[str] = []
        techniques = {"T1078"}
        ip = (results.get("get_ip_reputation") or [{}])[0]
        user = (results.get("get_user_profile") or [{}])[0]
        related = sum(r.get("count", 0) for r in results.get("search_related_alerts", []))
        raw = alert.get("raw") or {}

        if ip.get("corporate_egress"):
            score -= 40
            evidence.append(f"Source IP {ip.get('ip')} is a known corporate VPN egress")
        abuse = ip.get("abuse_score", 0) or 0
        if abuse >= 75:
            score += 40
            evidence.append(f"Source IP abuse score {abuse}/100 ({', '.join(ip.get('categories', []))})")
        elif abuse >= 30:
            score += 15
            evidence.append(f"Source IP has a moderate abuse score ({abuse}/100)")
        if ip.get("tor_exit"):
            score += 20
            evidence.append("Source IP is a Tor exit node")

        country = alert.get("country")
        if country and user.get("known") and country not in user.get("usual_countries", []):
            if not ip.get("corporate_egress"):
                score += 15
            evidence.append(f"Sign-in country {country} is outside the user's usual countries {user.get('usual_countries')}")
        ua = alert.get("user_agent") or ""
        if user.get("known") and ua and not any(k in ua for k in user.get("known_user_agents", [])):
            score += 10
            evidence.append("User agent does not match any of the user's known devices")

        mfa_denied = int(raw.get("mfa_denied_count", 0) or 0)
        if mfa_denied >= 5:
            score += 25
            techniques.add("T1621")
            evidence.append(f"{mfa_denied} MFA pushes denied before an approval (MFA fatigue pattern)")
        if raw.get("failed_attempts", 0) >= 20:
            score += 15
            techniques.add("T1110")
            evidence.append(f"{raw['failed_attempts']} failed sign-in attempts")
        if related:
            score += min(30, 15 * related)
            evidence.append(f"{related} related alert(s) on the same user or IP in the last 24h")

        if score >= 60:
            verdict, confidence = "malicious", min(0.95, 0.55 + score / 250)
        elif score >= 25:
            verdict, confidence = "suspicious", 0.6
        else:
            verdict, confidence = "benign", 0.85 if ip.get("corporate_egress") else 0.7

        privileged = bool(user.get("privileged"))
        severity = {"malicious": "critical" if privileged else "high", "suspicious": "medium", "benign": "low"}[verdict]

        actions: list[dict[str, str]] = []
        uname, sip = alert.get("user"), alert.get("src_ip")
        if verdict == "malicious":
            if uname:
                actions.append({"action": "revoke_sessions", "target": uname, "reason": "Likely account takeover; end active sessions"})
                actions.append({"action": "disable_user", "target": uname, "reason": "Prevent further access until the user re-verifies"})
            if sip and abuse >= 75:
                actions.append({"action": "block_ip", "target": sip, "reason": "High-abuse source IP"})
        elif verdict == "suspicious" and uname:
            actions.append({"action": "add_to_watchlist", "target": uname, "reason": "Heightened monitoring for 7 days"})
            actions.append({"action": "notify_user", "target": uname, "reason": "Ask the user to confirm the sign-in"})

        subject = f"Activity for {uname}" if uname else f"Activity from {sip}"
        summary = {
            "malicious": f"{subject} shows strong signs of an attack or account compromise.",
            "suspicious": f"{subject} has anomalies that need confirmation.",
            "benign": f"{subject} matches expected behavior.",
        }[verdict]
        if not evidence:
            evidence.append("No risk signals found in enrichment")

        # Only cite techniques supported by evidence.
        if verdict == "benign":
            techniques = set()
        return {
            "verdict": verdict,
            "severity": severity,
            "confidence": round(confidence, 2),
            "summary": summary,
            "evidence": evidence,
            "mitre_techniques": sorted(techniques),
            "recommended_actions": actions,
        }


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
