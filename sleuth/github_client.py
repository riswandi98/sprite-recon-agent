"""GitHub client for Sleuth -- report drafts only, via the connector.

The GitHub connector (OAuth) lets the agent read repos/issues and file
a report DRAFT as an issue in the operator's own repo. It never files
anything to a program, and it never opens pull requests.

All calls go through the Sprites gateway when on a Sprite (no token on
the box); direct API with GITHUB_TOKEN when running locally.
"""
from __future__ import annotations

from . import gateway


def create_draft_issue(conn: gateway.Connector, repo: str, title: str,
                       body: str) -> dict:
    """Create a draft issue in the operator's own repo.

    `repo` is "owner/name". The issue body carries a DRAFT banner and
    the issue is labelled `sleuth-draft` so it is never mistaken for a
    filed report.
    """
    return gateway.post_json(conn, f"repos/{repo}/issues", {
        "title": f"[DRAFT] {title}",
        "body": body + "\n\n---\n_Draft by Sleuth. NOT submitted to any program._",
        "labels": ["sleuth-draft"],
    })


def list_open_issues(conn: gateway.Connector, repo: str) -> list:
    return gateway.get_json(conn, f"repos/{repo}/issues?state=open&per_page=20")
