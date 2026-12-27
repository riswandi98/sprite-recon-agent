"""Connector resolution for Sleuth.

Sleuth talks to OpenRouter (LLM) and GitHub (report drafts) through the
Fly.io Sprites gateway whenever it runs on a Sprite, so no provider
credential ever lives on the box:

    http://sprite.internal/v1/gateway/<provider>/<connection_id>/<path>

No Authorization header is sent to the gateway: the gateway identifies
the calling Sprite and attaches the stored credential itself.

Outside a Sprite (local dev / CI) the same code falls back to direct
provider APIs with keys from the environment:

    OPENROUTER_API_KEY, GITHUB_TOKEN

Resolution order for each provider:
  1. Explicit gateway URL in env (SLEUTH_OPENROUTER_GATEWAY_URL /
     SLEUTH_GITHUB_GATEWAY_URL) -- set from `sprite-env connectors find`.
  2. `sprite-env connectors find <provider>` inside a Sprite (JSON).
  3. Direct API with an env key (local dev only).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import urllib.request
import urllib.error

OPENROUTER_DIRECT = "https://openrouter.ai/api/v1"
GITHUB_DIRECT = "https://api.github.com"

# Env vars for explicit gateway URLs (operator sets these from
# `sprite-env connectors find <provider>` output, or the Sprite's
# own startup script writes them).
ENV_GATEWAY = {
    "openrouter": "SLEUTH_OPENROUTER_GATEWAY_URL",
    "github": "SLEUTH_GITHUB_GATEWAY_URL",
}
ENV_KEY = {
    "openrouter": "OPENROUTER_API_KEY",
    "github": "GITHUB_TOKEN",
}
DIRECT_BASE = {
    "openrouter": OPENROUTER_DIRECT,
    "github": GITHUB_DIRECT,
}


class Connector:
    """One provider connection: either a gateway URL or a direct base + key."""

    def __init__(self, provider: str, base_url: str, via_gateway: bool):
        self.provider = provider
        self.base_url = base_url.rstrip("/")
        self.via_gateway = via_gateway

    def url(self, path: str) -> str:
        return self.base_url + "/" + path.lstrip("/")

    def headers(self, extra: dict | None = None) -> dict:
        # Gateway calls carry NO Authorization header -- the gateway
        # attaches the stored credential. Direct calls need the key.
        h = {"Content-Type": "application/json"}
        if not self.via_gateway:
            key = os.environ.get(ENV_KEY[self.provider], "")
            if self.provider == "openrouter":
                h["Authorization"] = f"Bearer {key}"
            else:
                h["Authorization"] = f"Bearer {key}"
                h["Accept"] = "application/vnd.github+json"
                h["X-GitHub-Api-Version"] = "2022-11-28"
        if extra:
            h.update(extra)
        return h


def _sprite_env_find(provider: str) -> str | None:
    """Ask sprite-env for the gateway URL of a connected provider.

    Returns the gateway_base_url string, or None if sprite-env is absent,
    the provider is not connected, or the Sprite is not granted access.
    """
    exe = shutil.which("sprite-env")
    if not exe:
        return None
    # NOTE: sprite-env prints JSON by default and treats any extra flag
    # (e.g. --json) as part of the query, failing with "too many
    # arguments". Call it bare: `sprite-env connectors find <provider>`.
    try:
        out = subprocess.run(
            [exe, "connectors", "find", provider],
            capture_output=True, text=True, timeout=20,
        )
    except (subprocess.SubprocessError, OSError):
        return None
    if out.returncode != 0:
        return None
    try:
        data = json.loads(out.stdout)
    except json.JSONDecodeError:
        return None
    conn = data.get("connector") or {}
    if data.get("match") != "connected":
        return None
    url = conn.get("gateway_base_url")
    return url or None


def resolve(provider: str) -> Connector | None:
    """Resolve a provider to a Connector, or None if nothing is configured."""
    env_url = os.environ.get(ENV_GATEWAY[provider])
    if env_url:
        return Connector(provider, env_url, via_gateway=True)
    gw = _sprite_env_find(provider)
    if gw:
        return Connector(provider, gw, via_gateway=True)
    if os.environ.get(ENV_KEY[provider]):
        return Connector(provider, DIRECT_BASE[provider], via_gateway=False)
    return None


def post_json(conn: Connector, path: str, payload: dict,
              timeout: int = 120) -> dict:
    """POST a JSON body through a connector; returns the decoded JSON."""
    req = urllib.request.Request(
        conn.url(path),
        data=json.dumps(payload).encode(),
        headers=conn.headers(),
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")[:500]
        raise RuntimeError(
            f"{conn.provider} POST {path} -> HTTP {e.code}: {body}") from e


def get_json(conn: Connector, path: str, timeout: int = 60) -> dict:
    """GET JSON through a connector; returns the decoded JSON."""
    req = urllib.request.Request(conn.url(path), headers=conn.headers())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")[:500]
        raise RuntimeError(
            f"{conn.provider} GET {path} -> HTTP {e.code}: {body}") from e


def describe() -> dict:
    """Human-readable status of both connectors (for --status / logs)."""
    out = {}
    for provider in ("openrouter", "github"):
        env_url = os.environ.get(ENV_GATEWAY[provider])
        if env_url:
            out[provider] = {"mode": "gateway (env)", "base": env_url}
            continue
        gw = _sprite_env_find(provider)
        if gw:
            out[provider] = {"mode": "gateway (sprite-env)", "base": gw}
            continue
        if os.environ.get(ENV_KEY[provider]):
            out[provider] = {"mode": "direct (env key)", "base": DIRECT_BASE[provider]}
            continue
        out[provider] = {"mode": "not configured", "base": None}
    return out
