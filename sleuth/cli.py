"""Sleuth CLI: bug-bounty recon + triage agent for Fly.io Sprites.

Usage:
    python -m sleuth.cli run --target vulnweb.com --out runs/demo
    python -m sleuth.cli run --target vulnweb.com --no-llm
    python -m sleuth.cli status

Pipeline: subfinder -> httpx -> nuclei -> dedup -> 7-Question Gate
(+ THE ONLY QUESTION) -> triage-ready report draft. NEVER auto-submits.

Only run against targets you own, that explicitly permit testing
(e.g. the Acunetix demo site testphp.vulnweb.com), or that are in scope
for a program you are enrolled in.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import dedup as dedup_mod
from . import gateway
from . import recon
from . import report as report_mod
from . import triage


def _log(msg: str) -> None:
    print(f"[sleuth] {msg}", flush=True)


def cmd_status() -> int:
    for provider, info in gateway.describe().items():
        print(f"{provider}: {info['mode']}" + (f" ({info['base']})" if info["base"] else ""))
    for tool in ("subfinder", "httpx", "nuclei"):
        print(f"{tool}: {'found' if recon.tool_available(tool) else 'MISSING'}")
    return 0


def cmd_run(args) -> int:
    target = args.target
    outdir = args.out
    os.makedirs(outdir, exist_ok=True)
    t0 = time.time()

    _log(f"target: {target}")
    _log(f"output: {outdir}")

    # --- connectors -------------------------------------------------
    llm_conn = None
    gh_conn = None
    model = args.model or os.environ.get("SLEUTH_MODEL", triage.DEFAULT_MODEL)
    if not args.no_llm:
        llm_conn = gateway.resolve("openrouter")
        if llm_conn is None:
            _log("WARNING: no OpenRouter connector -- triage runs "
                 "deterministic-only (HOLD, needs manual gate)")
        else:
            _log(f"OpenRouter via {'gateway' if llm_conn.via_gateway else 'direct key'}")
    if args.github_draft:
        gh_conn = gateway.resolve("github")
        if gh_conn is None:
            _log("WARNING: --github-draft requested but no GitHub connector "
                 "-- draft will be saved locally only")
        else:
            _log(f"GitHub via {'gateway' if gh_conn.via_gateway else 'direct key'}")

    # --- recon ------------------------------------------------------
    _log("stage 1/3: subfinder (passive subdomain enum)")
    try:
        subs = recon.enumerate_subdomains(target)
    except RuntimeError as e:
        _log(f"stage 1 failed: {e}")
        subs = []
    _log(f"  {len(subs)} subdomains")
    with open(os.path.join(outdir, "subdomains.txt"), "w") as f:
        f.write("\n".join(subs) + "\n")

    hosts = [target] + subs
    _log("stage 2/3: httpx (live hosts)")
    try:
        live = recon.probe_live(hosts)
    except RuntimeError as e:
        _log(f"stage 2 failed: {e}")
        live = []
    _log(f"  {len(live)} live hosts")
    with open(os.path.join(outdir, "live.json"), "w") as f:
        json.dump(live, f, indent=2)

    urls = [h["url"] for h in live if h.get("url")]
    _log("stage 3/3: nuclei (critical/high/medium)")
    nuclei_timed_out = False
    try:
        raw, nuclei_timed_out = recon.scan_nuclei(urls, timeout=args.nuclei_timeout)
    except RuntimeError as e:
        _log(f"stage 3 failed: {e}")
        raw = []
    _log(f"  {len(raw)} raw hits" + (" (timeboxed)" if nuclei_timed_out else ""))
    with open(os.path.join(outdir, "nuclei.jsonl"), "w") as f:
        for r in raw:
            f.write(json.dumps(r) + "\n")

    # --- dedup + triage ---------------------------------------------
    leads = dedup_mod.dedup(raw)
    _log(f"dedup: {len(raw)} -> {len(leads)} leads")
    triaged = []
    for i, lead in enumerate(leads, 1):
        _log(f"triage {i}/{len(leads)}: {lead.get('template_id')}")
        try:
            triaged.append(triage.triage_finding(llm_conn, model, target, lead))
        except RuntimeError as e:
            _log(f"  LLM triage failed ({e}) -- marking HOLD")
            lead.update({"verdict": "HOLD", "triage_mode": "llm-error",
                         "kill_reason": "", "severity": lead.get("severity", "unknown"),
                         "title": lead.get("name", ""), "impact": str(e),
                         "next_proof": "Re-run LLM triage.", "fix": "",
                         "q": {f"q{j}": None for j in range(1, 8)}})
            triaged.append(lead)
    with open(os.path.join(outdir, "leads.json"), "w") as f:
        json.dump(triaged, f, indent=2)

    n_pass = sum(1 for x in triaged if x.get("verdict") == "PASS")
    n_hold = sum(1 for x in triaged if x.get("verdict") == "HOLD")
    n_kill = sum(1 for x in triaged if x.get("verdict") == "KILL")
    _log(f"verdicts: {n_pass} PASS / {n_hold} HOLD / {n_kill} KILL")

    # --- report -----------------------------------------------------
    recon_summary = {"subdomains": subs, "live": live,
                     "raw_findings": len(raw),
                     "nuclei_timed_out": nuclei_timed_out,
                     "nuclei_timeout_s": args.nuclei_timeout}
    triage_mode = "llm" if llm_conn else "deterministic"
    text = report_mod.render(target, recon_summary, triaged, model, triage_mode)
    report_path = os.path.join(outdir, "TRIAGE-REPORT.md")
    with open(report_path, "w") as f:
        f.write(text)
    _log(f"report: {report_path}")

    # --- optional GitHub draft (own repo only, draft only) ----------
    if args.github_draft and gh_conn is not None:
        repo = args.github_draft
        title = f"Sleuth triage draft -- {target} ({n_pass} PASS / {n_hold} HOLD / {n_kill} KILL)"
        try:
            issue = __import__("sleuth.github_client", fromlist=["create_draft_issue"]).create_draft_issue(
                gh_conn, repo, title, text)
            _log(f"GitHub draft issue: {issue.get('html_url')}")
            with open(os.path.join(outdir, "github-draft.json"), "w") as f:
                json.dump(issue, f, indent=2)
        except RuntimeError as e:
            _log(f"GitHub draft failed (report still saved locally): {e}")

    _log(f"done in {time.time() - t0:.0f}s -- DRAFT ONLY, nothing submitted")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sleuth", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="show connector + tool status")
    r = sub.add_parser("run", help="run the recon + triage pipeline")
    r.add_argument("--target", required=True, help="domain to recon (e.g. vulnweb.com)")
    r.add_argument("--out", default="runs/run1", help="output directory")
    r.add_argument("--model", default=None, help="OpenRouter model id")
    r.add_argument("--no-llm", action="store_true",
                   help="skip LLM triage (deterministic gate only)")
    r.add_argument("--nuclei-timeout", type=int, default=600,
                   help="seconds to let nuclei run before keeping partial results")
    r.add_argument("--github-draft", default=None, metavar="OWNER/REPO",
                   help="also file the report as a DRAFT issue in this repo")
    args = p.parse_args(argv)
    if args.cmd == "status":
        return cmd_status()
    return cmd_run(args)


if __name__ == "__main__":
    sys.exit(main())
