"""Canonical JSON, hashing, and the tool-result envelope. Single source."""
import hashlib
import json


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def config_hash(cfg: dict) -> str:
    return sha256_hex(canonical(cfg))


def ok(summary, artifacts=None, next_actions=None):
    return {"status": "ok", "summary": str(summary),
            "next_actions": list(next_actions or []),
            "artifacts": list(artifacts or []), "error": None}


def err(code, message, safe_retry=False):
    return {"status": "error", "summary": str(message),
            "next_actions": [], "artifacts": [],
            "error": {"code": code, "message": str(message), "safe_retry": bool(safe_retry),
                      "stop_condition": None}}


def blocked(code, message):
    r = err(code, message)
    r["status"] = "blocked"
    return r
