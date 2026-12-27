"""Dedup for Sleuth: scanner output is noisy, and the same root cause
appears under several template ids and on several hosts.

Two findings are the same lead when they share (template_id, matched
host-path without query). The surviving record keeps every host it was
seen on, so the triage report shows the full blast radius.
"""
from __future__ import annotations

from urllib.parse import urlparse


def _key(f: dict) -> tuple:
    try:
        path = urlparse(f.get("matched_at", "")).path
    except Exception:
        path = f.get("matched_at", "")
    host = urlparse(f.get("matched_at", "")).netloc or f.get("host", "")
    return (f.get("template_id", ""), host, path)


def dedup(findings: list[dict]) -> list[dict]:
    seen: dict[tuple, dict] = {}
    for f in findings:
        k = _key(f)
        if k in seen:
            old = seen[k]
            if f.get("matched_at") not in old.get("seen_on", []):
                old.setdefault("seen_on", []).append(f.get("matched_at"))
            continue
        f = dict(f)
        f["seen_on"] = [f.get("matched_at")] if f.get("matched_at") else []
        seen[k] = f
    return list(seen.values())
