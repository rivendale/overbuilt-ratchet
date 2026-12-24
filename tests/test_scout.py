"""Offline fixture tests for Stage 1 scout (zero network calls)."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from overbuilt_ratchet import cli, scout


def _b64(text: str) -> dict[str, str]:
    return {"encoding": "base64", "content": base64.b64encode(text.encode("utf-8")).decode("ascii")}


def _fake_api(routes: dict[str, Any]):
    def _call(endpoint: str) -> Any:
        if endpoint not in routes:
            raise RuntimeError(f"404 {endpoint}")
        return routes[endpoint]

    return _call


def test_detect_ai_policy_is_conservative() -> None:
    assert scout.detect_ai_policy(["Welcome! AI-assisted PRs are welcome."]) == "allowed"
    mixed = ["AI-assisted PRs are welcome", "No AI issues allowed."]
    assert scout.detect_ai_policy(mixed) == "forbidden"
    assert scout.detect_ai_policy(["Do not use AI to open issues."]) == "forbidden"
    assert scout.detect_ai_policy(["Standard open-source README."]) == "unknown"


def test_scout_filters_ranks_and_skips_forbidden() -> None:
    now = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
    sha_a = "a" * 40
    sha_b = "b" * 40
    sha_c = "c" * 40
    routes = {
        "search/code?q=.mcp.json&per_page=20": {
            "items": [
                {"repository": {"full_name": "org/active-friendly"}},
                {"repository": {"full_name": "org/anti-ai"}},
                {"repository": {"full_name": "org/stale-repo"}},
                {"repository": {"full_name": "org/excluded-repo"}},
                {"repository": {"full_name": "org/quiet-ok"}},
            ]
        },
        "repos/org/active-friendly": {
            "stargazers_count": 120,
            "pushed_at": "2026-12-20T10:00:00Z",
            "default_branch": "main",
            "license": {"spdx_id": "MIT"},
        },
        "repos/org/active-friendly/branches/main": {"commit": {"sha": sha_a}},
        "repos/org/active-friendly/contents/CONTRIBUTING.md": _b64(
            "AI-assisted contributions are welcome."
        ),
        "repos/org/active-friendly/issues?state=closed&per_page=30&sort=updated&direction=desc": [
            {
                "state_reason": "completed",
                "created_at": "2026-12-18T10:00:00Z",
                "closed_at": "2026-12-19T10:00:00Z",
                "author_association": "NONE",
                "comments": 2,
            },
            {
                "state_reason": "completed",
                "created_at": "2026-12-19T10:00:00Z",
                "closed_at": "2026-12-19T22:00:00Z",
                "author_association": "CONTRIBUTOR",
                "comments": 1,
            },
        ],
        "repos/org/anti-ai": {
            "stargazers_count": 500,
            "pushed_at": "2026-12-22T10:00:00Z",
            "default_branch": "main",
        },
        "repos/org/anti-ai/branches/main": {"commit": {"sha": sha_b}},
        "repos/org/anti-ai/contents/CONTRIBUTING.md": _b64(
            "Please: No AI-generated issues or PRs."
        ),
        "repos/org/stale-repo": {
            "stargazers_count": 90,
            "pushed_at": "2026-09-01T10:00:00Z",
            "default_branch": "main",
        },
        "repos/org/quiet-ok": {
            "stargazers_count": 20,
            "pushed_at": "2026-12-15T10:00:00Z",
            "default_branch": "main",
            "license": {"spdx_id": "Apache-2.0"},
        },
        "repos/org/quiet-ok/branches/main": {"commit": {"sha": sha_c}},
        "repos/org/quiet-ok/issues?state=closed&per_page=30&sort=updated&direction=desc": [],
    }
    found = scout.scout(
        [".mcp.json"],
        min_stars=15,
        active_days=30,
        exclude=["org/excluded-repo"],
        gh_api=_fake_api(routes),
        now=now,
    )
    assert [c.repo for c in found] == ["org/active-friendly", "org/quiet-ok"]
    assert found[0].ai_policy == "allowed"
    assert found[0].issues_closed_30d == 2
    assert found[0].median_close_hours == 18.0
    assert found[0].score > found[1].score
    assert found[0].head_sha == sha_a


def test_cli_scout_respects_dry_run(tmp_path: Path, monkeypatch) -> None:
    out = tmp_path / "candidates.json"
    monkeypatch.setattr(scout, "scout", lambda *args, **kwargs: [])
    assert cli.main(["scout", "--query", ".mcp.json", "--out", str(out)]) == 0
    assert not out.exists()
    assert cli.main(["--no-dry-run", "scout", "--query", ".mcp.json", "--out", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8")) == []
