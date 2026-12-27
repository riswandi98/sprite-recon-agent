# Sleuth — bug-bounty recon + triage agent for Fly.io Sprites

**Fly.io Hack-mas 2026 entry.** Sleuth is a recon + triage agent that lives on a
[Fly.io Sprite](https://fly.io/docs/sprites/) (Sprites 2, persistent
hardware-isolated Linux). Give it a target domain and it runs the standard
recon pipeline, dedups the noise, and triages every candidate with the
bug-bounty **7-Question Gate** and **THE ONLY QUESTION** — then writes a
triage-ready report **draft**. It never submits anything to any program.

> **THE ONLY QUESTION:** "Can an attacker do this RIGHT NOW against a real
> user who has taken NO unusual actions — and does it cause real harm
> (stolen money, leaked PII, account takeover, code execution)?"
> If the answer is NO, the lead is killed. Most scanner hits die here.

## What it does

```
target domain
  └─ subfinder        passive subdomain enumeration
  └─ httpx            live-host probing (status, title, tech)
  └─ nuclei           scan, critical/high/medium templates only
  └─ dedup            same template + same host-path = one lead
  └─ 7-Question Gate  deterministic always-rejected filter first,
                       then LLM triage (OpenRouter) per surviving lead
  └─ TRIAGE-REPORT.md draft only — PASS / HOLD / KILL with reasons
       └─ optional: file the draft as a GitHub issue in your own repo
```

Verdicts:

| Verdict | Meaning |
|---------|---------|
| **PASS** | All 7 gate questions YES. Triage-ready candidate. Still needs human re-validation before filing. |
| **HOLD** | Needs one named proof before it counts as a finding. |
| **KILL** | Fails the gate, matches the always-rejected list, or is theoretical-only. |

## The security story (why this belongs on a Sprite)

Sleuth processes **untrusted data by design** — scanner output from targets
it does not control. Two things keep that safe:

1. **Credentials never live on the box.** The agent calls OpenRouter (LLM)
   and GitHub (report drafts) through the **Sprites gateway**:
   `http://sprite.internal/v1/gateway/<provider>/<connection_id>/<path>`.
   The gateway identifies the calling Sprite and attaches the stored
   credential. Sleuth only knows the connector ID — it never sees a token,
   so no prompt injection, scanner payload, or stray log line can leak one.
   Rotating a credential means touching the connector once, not every Sprite.
2. **Deny-by-default access policy.** Each connector grants access only to
   Sprites that match its policy (name prefix / labels). A connector with
   no policy refuses every Sprite. GitHub access is further scoped to the
   operator's own repo, and the agent only ever creates **draft** issues.

Locally (off-Sprite) the same code falls back to direct provider APIs with
keys from the environment — same behavior, different transport.

## Quickstart on a Sprite

```bash
# 1. Inside the Sprite, clone and set up recon tools (once)
git clone https://github.com/riswandi98/sprite-recon-agent.git
cd sprite-recon-agent
bash setup-sprite.sh        # Go + subfinder + httpx + nuclei + templates

# Note: files copied with `fly sprites file push` land root-owned; the
# Sprite shell runs as user `sprite`, so after any push run:
#   sudo chown -R sprite:sprite /home/sprite/sprite-recon-agent

# 2. Discover the connectors (no keys pasted into the Sprite)
sprite-env connectors find openrouter
sprite-env connectors find github
#    -- or from your machine: fly sprites connectors list --sprite <name>

# 3. Run the demo (safe public target, see below)
bash demo.sh
```

No `.env` file, no pasted tokens. If a connector is missing, `sleuth status`
says so plainly and triage falls back to deterministic-only mode.

## Connectors (both required for the full pipeline)

| Connector | Provider auth | Used for | Gateway path |
|-----------|---------------|----------|--------------|
| **OpenRouter** | Bring your own key, or the managed connector | LLM triage (7-Question Gate per lead) | `openrouter/<connection_id>/chat/completions` |
| **GitHub** | OAuth | Read repos/issues; file the report as a **draft** issue in your own repo | `github/<connection_id>/repos/<owner>/<repo>/issues` |

Setup (dashboard, one time per org): **Connectors → Add connection** →
approve the GitHub OAuth screen / paste your OpenRouter key (or enable the
managed OpenRouter connector) → set the access policy so the Sleuth Sprite
(name prefix or label) can use it. Until a policy grants access, the
connector is dormant.

The default model is a free OpenRouter model
(`google/gemma-4-31b-it:free`); override with `--model` or
`SLEUTH_MODEL`. Any OpenRouter model ID works — free `:free` models rotate
and share a rate-limited pool, so if the default 429s, retry or pick
another free model from `openrouter.ai/models`.

## Usage

```bash
# Full pipeline (LLM triage via the OpenRouter connector)
python3 -m sleuth.cli run --target vulnweb.com --out runs/demo

# Deterministic-only triage (no model configured)
python3 -m sleuth.cli run --target vulnweb.com --out runs/demo --no-llm

# Also file the report as a DRAFT issue in your own repo
python3 -m sleuth.cli run --target vulnweb.com --out runs/demo \
  --github-draft riswandi98/sprite-recon-agent

# Status: connectors + tools
python3 -m sleuth.cli status
```

Output in `--out`: `subdomains.txt`, `live.json`, `nuclei.jsonl`,
`leads.json`, `TRIAGE-REPORT.md` (and `github-draft.json` when used).

## Demo target

The demo runs against **vulnweb.com** (Acunetix demo site, built for
scanner testing) — `testphp.vulnweb.com` and its siblings. It is the only
target the demo ever touches.

**Only run Sleuth against targets you own, that explicitly permit testing,
or that are in scope for a program you are enrolled in.** The agent has no
authenticated-testing mode and creates no accounts.

## Local development (off-Sprite)

```bash
python3 -m unittest discover -s tests -v   # offline unit tests
SLEUTH_MODEL=<model> OPENROUTER_API_KEY=<key> python3 -m sleuth.cli run \
  --target vulnweb.com --out runs/local
```

No third-party Python dependencies — standard library only (Python 3.10+).
Recon tools (`subfinder`, `httpx`, `nuclei`) must be on `PATH`; install
with `setup-sprite.sh` or from
[ProjectDiscovery](https://github.com/projectdiscovery).

## Method

Triage follows the bug-bounty master workflow: recon → learn → hunt →
validate → report, with the 7-Question Gate run **before** any report is
written and the always-rejected list (missing headers alone, banner
disclosure, self-XSS, open redirect alone, logout CSRF, GraphQL
introspection alone, no rate limit on non-critical forms, ...) killed
deterministically. Scanner output is a lead, never a bug. A "no credible
finding" result is a valid outcome — the demo run's honest tally is in
its report.

## Files

| Path | What it is |
|------|------------|
| `sleuth/cli.py` | Entry point (`run` / `status`) |
| `sleuth/gateway.py` | Connector resolution (gateway → sprite-env → direct env key) |
| `sleuth/recon.py` | subfinder / httpx / nuclei wrappers |
| `sleuth/dedup.py` | Lead dedup by template + host-path |
| `sleuth/triage.py` | Always-rejected filter + LLM 7-Question Gate |
| `sleuth/report.py` | Draft report renderer (banner: DRAFT ONLY) |
| `sleuth/github_client.py` | Draft-issue filing via the GitHub connector |
| `setup-sprite.sh` | One-time Sprite setup (Go + recon tools) |
| `demo.sh` | Scripted demo run against vulnweb.com |
| `tests/test_sleuth.py` | Offline unit tests |

## License

MIT — see [LICENSE](LICENSE).
