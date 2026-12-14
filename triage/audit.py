"""Append-only, hash-chained audit log (JSON Lines).

Each record stores the hash of the record before it, so editing or deleting any
earlier line breaks the chain and `verify()` reports where. For real
tamper-resistance, also ship the log to write-once storage (S3 Object Lock, GCS
bucket lock) or your SIEM.
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _digest(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _last(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS
        last_line = ""
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last_line = line
        if not last_line:
            return 0, GENESIS
        rec = json.loads(last_line)
        return int(rec["seq"]), rec["hash"]

    def append(self, event: str, actor: str, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            seq, prev = self._last()
            record = {
                "seq": seq + 1,
                "ts": datetime.now(timezone.utc).isoformat(),
                "event": event,
                "actor": actor,
                "data": data,
                "prev_hash": prev,
            }
            record["hash"] = _digest(record)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True, default=str) + "\n")
            return record

    def verify(self) -> tuple[bool, str]:
        if not self.path.exists():
            return True, "No audit log yet"
        prev, expected_seq = GENESIS, 1
        with self.path.open("r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, start=1):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    return False, f"Line {lineno}: not valid JSON"
                if rec.get("seq") != expected_seq:
                    return False, f"Line {lineno}: expected seq {expected_seq}, found {rec.get('seq')}"
                if rec.get("prev_hash") != prev:
                    return False, f"Line {lineno}: chain broken (prev_hash mismatch)"
                if _digest(rec) != rec.get("hash"):
                    return False, f"Line {lineno}: record content was modified"
                prev, expected_seq = rec["hash"], expected_seq + 1
        return True, f"OK: {expected_seq - 1} records, chain intact"
