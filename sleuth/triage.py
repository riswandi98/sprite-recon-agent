"""LLM triage for Sleuth.

Every scanner finding is a LEAD, never a bug. Each lead is run through
the 7-Question Gate plus THE ONLY QUESTION from the bug-bounty master
workflow:

    "Can an attacker do this RIGHT NOW against a real user who has taken
    NO unusual actions -- and does it cause real harm (stolen money,
    leaked PII, account takeover, code execution)?"

If the answer is NO, the lead is KILLED. Only PASS leads become
triage-ready report drafts -- and the agent NEVER submits them.

A deterministic pre-filter runs first (no LLM needed): scanner hits that
match the always-rejected list are killed outright with the reason
recorded. The LLM only sees what survives that filter.
"""
from __future__ import annotations

import json
import re

from . import gateway

DEFAULT_MODEL = "google/gemma-4-31b-it:free"
# Free :free models on OpenRouter rotate and are rate-limited on the shared
# pool (llama-3.3-70b-instruct:free was removed entirely in Dec 2026).
# Override per run with --model or SLEUTH_MODEL.

# Scanner hits that are never findings on their own (from the master
# workflow's always-rejected list). Matched case-insensitively against
# the template id + name. A hit here is KILLed before any LLM call.
ALWAYS_REJECTED = [
    "missing.*header", "hsts", "csp.*missing", "x-frame-options",
    "spf", "dkim", "dmarc", "banner", "version.*disclosure",
    "clickjack", "tabnabbing", "csv.*injection", "self-xss",
    "open redirect", "logout.*csrf", "graphql.*introspection",
    "cookie.*httponly", "cookie.*secure", "ssl.*cipher",
    "mixed content", "autocomplete", "broken link",
    "no rate limit", "concurrent session", "internal ip",
]

THE_ONLY_QUESTION = (
    "Can an attacker do this RIGHT NOW against a real user who has taken "
    "NO unusual actions -- and does it cause real harm (stolen money, "
    "leaked PII, account takeover, code execution)?"
)

TRIAGE_SYSTEM = """You are a bug-bounty triager. You are strict, skeptical, and
evidence-bound. A scanner finding is a LEAD, never a bug. Most leads die.

THE ONLY QUESTION: {only_q}

If the answer is NO, verdict is KILL. Do not write a report for it.

THE 7-QUESTION GATE -- all 7 must be YES for PASS:
Q1: Can this be exploited RIGHT NOW with a real proof (exact request)?
Q2: Does it affect a REAL user who took NO unusual actions?
Q3: Is the impact concrete (money, PII, account takeover, code execution)?
Q4: Is the asset in scope (the target domain given)?
Q5: Is it plausibly NOT a duplicate / known issue?
Q6: Is it NOT on the always-rejected list (missing headers alone, banner
    disclosure, clickjacking on non-sensitive pages, self-XSS, open
    redirect alone, logout CSRF, introspection alone, no rate limit on
    non-critical forms)?
Q7: Would a tired triager at 5pm on a Friday say "yes, that's a real bug"?

Verdicts:
- PASS: all 7 YES. A real, triage-ready candidate. Give it a severity.
- HOLD: needs a specific next proof (name it). Not a finding yet.
- KILL: any gate NO, or theoretical-only, or no concrete victim harm.

Answer with STRICT JSON only, no other text:
{{"verdict": "PASS|HOLD|KILL", "q1": true/false, "q2": true/false,
  "q3": true/false, "q4": true/false, "q5": true/false, "q6": true/false,
  "q7": true/false, "severity": "critical|high|medium|low|none",
  "title": "one-line impact-led title, or empty",
  "impact": "2-3 sentences: what an attacker can DO, who loses what",
  "next_proof": "the one concrete check that would move HOLD to PASS, or empty",
  "fix": "one sentence of concrete remediation, or empty"}}
""".format(only_q=THE_ONLY_QUESTION)


def deterministic_kill(finding: dict) -> str | None:
    """Return the kill reason if the finding matches the always-rejected
    list, else None. Runs before any LLM call."""
    hay = f"{finding.get('template_id','')} {finding.get('name','')}".lower()
    for pat in ALWAYS_REJECTED:
        if re.search(pat, hay):
            return f"always-rejected: matches '{pat}' (scanner noise, no concrete harm)"
    return None


def _extract_json(text: str) -> dict | None:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    m = re.search(r"\{.*\}", text, re.S)
    if m:
        try:
            return json.loads(m.group(0))
        except json.JSONDecodeError:
            return None
    return None


def llm_triage(conn: gateway.Connector, model: str, target: str,
               finding: dict) -> dict:
    """Send one finding to the model through the connector; return the
    parsed verdict dict. Raises RuntimeError on transport/parse failure."""
    user = (
        f"Target (in scope): {target}\n"
        f"Scanner: nuclei, template {finding.get('template_id')}\n"
        f"Finding: {finding.get('name')}\n"
        f"Severity (scanner): {finding.get('severity')}\n"
        f"Host: {finding.get('host')}\n"
        f"Matched URL: {finding.get('matched_at')}\n"
        f"Evidence (truncated):\n{finding.get('evidence','')[:2000]}\n\n"
        "Run the 7-Question Gate and answer with strict JSON only."
    )
    resp = gateway.post_json(conn, "chat/completions", {
        "model": model,
        "messages": [
            {"role": "system", "content": TRIAGE_SYSTEM},
            {"role": "user", "content": user},
        ],
        "temperature": 0.1,
        "max_tokens": 800,
    }, timeout=120)
    try:
        text = resp["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as e:
        raise RuntimeError(f"unexpected OpenRouter response shape: {str(resp)[:300]}") from e
    verdict = _extract_json(text)
    if verdict is None:
        raise RuntimeError(f"model returned non-JSON: {text[:300]}")
    return verdict


def triage_finding(conn: gateway.Connector | None, model: str, target: str,
                   finding: dict) -> dict:
    """Full triage for one finding. Returns the finding dict annotated
    with verdict fields. No LLM configured -> deterministic-only triage
    (always-rejected filter + HOLD for the rest, labelled as such)."""
    reason = deterministic_kill(finding)
    if reason:
        finding.update({
            "verdict": "KILL", "triage_mode": "deterministic",
            "kill_reason": reason, "severity": "none",
            "title": "", "impact": "", "next_proof": "", "fix": "",
            "q": {f"q{i}": False for i in range(1, 8)},
        })
        return finding
    if conn is None:
        finding.update({
            "verdict": "HOLD", "triage_mode": "deterministic-no-llm",
            "kill_reason": "",
            "severity": finding.get("severity", "unknown"),
            "title": finding.get("name", ""),
            "impact": "Not triaged by LLM (no model configured). Needs the "
                      "7-Question Gate run before it counts as a finding.",
            "next_proof": "Run LLM triage (OpenRouter connector) or manual "
                          "7-Question Gate.",
            "fix": "",
            "q": {f"q{i}": None for i in range(1, 8)},
        })
        return finding
    verdict = llm_triage(conn, model, target, finding)
    finding.update({
        "verdict": verdict.get("verdict", "HOLD"),
        "triage_mode": "llm",
        "kill_reason": "",
        "severity": verdict.get("severity", "none"),
        "title": verdict.get("title", ""),
        "impact": verdict.get("impact", ""),
        "next_proof": verdict.get("next_proof", ""),
        "fix": verdict.get("fix", ""),
        "q": {f"q{i}": verdict.get(f"q{i}") for i in range(1, 8)},
    })
    return finding
