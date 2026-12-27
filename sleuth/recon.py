"""Recon pipeline for Sleuth: subfinder -> httpx -> nuclei.

Each stage shells out to the ProjectDiscovery tool of the same name
(installed by setup-sprite.sh on a Sprite). Missing tools are reported
clearly and the pipeline continues with what it has -- a missing stage
never silently pretends it ran.

Rate limits are deliberately polite: this agent only runs against
targets the operator owns, that explicitly permit testing (e.g. the
Acunetix demo site testphp.vulnweb.com), or that are in scope for a
program the operator is enrolled in.
"""
from __future__ import annotations

import json
import shutil
import subprocess

DEFAULT_TIMEOUT = 600


def _run(cmd: list[str], timeout: int = DEFAULT_TIMEOUT) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def enumerate_subdomains(domain: str, timeout: int = 300) -> list[str]:
    """Passive subdomain enumeration. Returns a sorted unique list."""
    if not tool_available("subfinder"):
        raise RuntimeError("subfinder not found -- run setup-sprite.sh first")
    proc = _run(["subfinder", "-d", domain, "-silent"], timeout=timeout)
    subs = sorted({line.strip() for line in proc.stdout.splitlines() if line.strip()})
    return subs


def probe_live(hosts: list[str], timeout: int = 300) -> list[dict]:
    """Probe hosts for liveness. Returns [{url, status, title, tech}]."""
    if not tool_available("httpx"):
        raise RuntimeError("httpx not found -- run setup-sprite.sh first")
    if not hosts:
        return []
    inp = "\n".join(hosts)
    proc = subprocess.run(
        ["httpx", "-silent", "-json", "-status-code", "-title", "-tech-detect",
         "-threads", "25", "-timeout", "10"],
        input=inp, capture_output=True, text=True, timeout=timeout,
    )
    live = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        live.append({
            "url": d.get("url", ""),
            "status": d.get("status_code"),
            "title": (d.get("title") or "")[:120],
            "tech": ", ".join(d.get("tech", []) or [])[:200],
        })
    return live


def scan_nuclei(urls: list[str], timeout: int = 600) -> tuple[list[dict], bool]:
    """Run nuclei (critical/high/medium) over live URLs. Streams JSONL
    output as it arrives, so a timebox still keeps every finding found
    so far. Returns (findings, timed_out). Empty list when nothing
    matched -- that is a valid result."""
    if not tool_available("nuclei"):
        raise RuntimeError("nuclei not found -- run setup-sprite.sh first")
    if not urls:
        return [], False
    inp = "\n".join(urls)
    proc = subprocess.Popen(
        ["nuclei", "-silent", "-jsonl", "-severity", "critical,high,medium",
         "-c", "25", "-rate-limit", "100", "-timeout", "10"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True,
    )
    findings: list[dict] = []
    timed_out = False
    try:
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(inp)
        proc.stdin.close()
        # Read lines until EOF or the timebox. select() keeps this from
        # blocking forever on a quiet pipe.
        import select
        import time as _time
        deadline = _time.time() + timeout
        buf = ""
        while True:
            remaining = deadline - _time.time()
            if remaining <= 0:
                timed_out = True
                break
            r, _, _ = select.select([proc.stdout], [], [], min(remaining, 5))
            if not r:
                if proc.poll() is not None:
                    break
                continue
            chunk = proc.stdout.read(65536)
            if not chunk:
                break
            buf += chunk
            while "\n" in buf:
                line, buf = buf.split("\n", 1)
                f = _parse_nuclei_line(line)
                if f is not None:
                    findings.append(f)
        if buf.strip():
            f = _parse_nuclei_line(buf)
            if f is not None:
                findings.append(f)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
    return findings, timed_out


def _parse_nuclei_line(line: str) -> dict | None:
    line = line.strip()
    if not line:
        return None
    try:
        d = json.loads(line)
    except json.JSONDecodeError:
        return None
    info = d.get("info", {}) or {}
    return {
        "template_id": d.get("template-id", ""),
        "name": info.get("name", ""),
        "severity": (info.get("severity") or "unknown").lower(),
        "host": d.get("host", ""),
        "matched_at": d.get("matched-at", ""),
        "evidence": (d.get("extracted-results") or [""])[0][:500]
                    if d.get("extracted-results") else "",
    }
