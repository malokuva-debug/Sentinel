"""Canonical SHA-256 chain primitives for append-only audit records."""
import hashlib
import json


def audit_digest(previous_hash: str, row_id: int, event: str, detail: str, created_at: str) -> str:
    payload = json.dumps({"previous_hash": previous_hash, "id": row_id, "event": event, "detail": detail, "created_at": created_at}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()
