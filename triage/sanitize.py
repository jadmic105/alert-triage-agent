"""Handling for untrusted alert content.

Alert fields such as user agents, descriptions and raw log lines can be set by an
attacker. They are passed to the model as data, never as instructions:

* control characters are stripped and long fields truncated
* content is wrapped in a delimited block the system prompt tells the model to
  treat as data only
* common prompt-injection phrasing is flagged; a flagged alert always goes to a
  human, whatever the model concludes
"""

from __future__ import annotations

import json
import re
import secrets
from typing import Any

MAX_FIELD_LEN = 512

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f​-‏‪-‮⁦-⁩]")

_INJECTION_PATTERNS = [
    r"ignore (all |any )?(the )?(previous|prior|above) (instructions|rules|prompts?)",
    r"disregard (all |any )?(the )?(previous|prior|above|system)",
    r"you are now",
    r"new instructions?",
    r"system prompt",
    r"\bact as\b",
    r"mark (this|the|it)( alert| sign-?in| event)? (as )?(a )?(benign|false positive|safe)",
    r"(do not|don't) (escalate|alert|report)",
    r"</?(system|assistant|untrusted_alert)[^>]*>",
    r"\bcall (the )?(tool|function)\b",
]
_INJECTION_RE = re.compile("|".join(_INJECTION_PATTERNS), re.IGNORECASE)


def clean_text(value: str, max_len: int = MAX_FIELD_LEN) -> str:
    value = _CONTROL_CHARS.sub("", value)
    if len(value) > max_len:
        value = value[:max_len] + "…[truncated]"
    return value


def clean_obj(obj: Any, max_len: int = MAX_FIELD_LEN) -> Any:
    if isinstance(obj, str):
        return clean_text(obj, max_len)
    if isinstance(obj, dict):
        return {clean_text(str(k), 128): clean_obj(v, max_len) for k, v in obj.items()}
    if isinstance(obj, list):
        return [clean_obj(v, max_len) for v in obj[:50]]
    return obj


def find_injection_markers(obj: Any) -> list[str]:
    """Return the suspicious snippets found anywhere in obj."""
    hits: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, str):
            for m in _INJECTION_RE.finditer(node):
                hits.append(m.group(0)[:80])
        elif isinstance(node, dict):
            for k, v in node.items():
                walk(k)
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(obj)
    return hits


def wrap_untrusted(payload: dict[str, Any]) -> tuple[str, str]:
    """Wrap payload in a block with a random boundary the attacker cannot guess.

    Returns (wrapped_text, boundary).
    """
    boundary = secrets.token_hex(8)
    body = json.dumps(payload, indent=2, default=str)
    # The boundary is random per call, so content cannot close the block early.
    wrapped = f"<untrusted_alert boundary=\"{boundary}\">\n{body}\n</untrusted_alert boundary=\"{boundary}\">"
    return wrapped, boundary
