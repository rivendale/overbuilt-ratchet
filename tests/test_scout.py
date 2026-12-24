"""Offline fixture tests for Stage 1 scout (zero network calls)."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from overbuilt_ratchet import cli, scout


def _b64(text: str) -> dict[str, str]:
    encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
    return {"encoding": "base64", "content": encoded + "\n"}


def _fake_api(routes: dict[str, Any]):
    def _call(endpoint: str) -> Any:
        if endpoint not in routes:
            raise FileNotFoundError(f"404 {endpoint}")
        val = routes[endpoint]
        if isinstance(val, Exception):
            raise val
        return val

    return _call


def test_detect_ai_policy_handles_nuances() -> None:
    assert scout.detect_ai_policy(["Welcome! AI-assisted PRs are welcome."]) == "allowed"
    mixed = ["AI-assisted PRs are welcome", "No AI issues allowed."]
    assert scout.detect_ai_policy(mixed) == "forbidden"
    assert scout.detect_ai_policy(["Do not use AI to open issues."]) == "forbidden"
    assert scout.detect_ai_policy(["We do not accept AI-generated issues."]) == "forbidden"
    assert scout.detect_ai_policy(["AI-generated reports are not allowed."]) == "forbidden"
    # False-positive regressions: must NOT be marked forbidden
    assert scout.detect_ai_policy(["No AI experience required to contribute."]) == "unknown"
    assert scout.detect_ai_policy(["No AI API key needed to run tests."]) == "unknown"
    assert scout.detect_ai_policy(["Standard open-source README."]) == "unknown"


def test_scout_filters_ranks_and_fails_closed() -> None:
    now = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
    sha_a = "a" * 40
    sha_b = "b" * 40
    sha_c = "c" * 40
    routes: dict[str, Any] = {
        "search/code?q=.mcp.json&per_page=20": {
            "items": [
                {"repository": {"full_name": "org/active-friendly"}},
                {"repository": {"full_name": "org/anti-ai-tpl"}},
                {"repository": {"full_name": "org/policy-500"}},
                {"repository": {"full_name": "org/int-sha"}},
                {"repository": {"full_name": "org/stale-repo"}},
                {"repository": {"full_name": "org/excluded-repo"}},
                {"repository": {"full_name": "../bad"}},
                {"repository": {"full_name": "org/.."}},
                {"repository": {"full_name": "org/quiet-ok"}},
            ]
        },
        "repos/org/active-friendly": {
            "stargazers_count": 120,
            "pushed_at": "2026-12-20T10:00:00",  # naive UTC timestamp must not crash
            "default_branch": "main",
            "license": {"spdx_id": "MIT"},
        },
        "repos/org/active-friendly/branches/main": {"commit": {"sha": sha_a}},
        "repos/org/active-friendly/contents/CONTRIBUTING.md": _b64(
            "AI-assisted contributions are welcome."
        ),
        "repos/org/active-friendly/issues?state=closed&per_page=100&sort=updated&direction=desc": [
            {
                "state_reason": "completed",
                "created_at": "2026-12-18T10:00:00Z",
                "closed_at": "2026-12-19T10:00:00Z",
                "author_association": "NONE",
                "comments": 2,
            },
            {
                "state_reason": None,  # missing reason must NOT count as completed
                "created_at": "2026-12-18T10:00:00Z",
                "closed_at": "2026-12-19T10:00:00Z",
                "author_association": "NONE",
                "comments": 1,
            },
            {
                "state_reason": "completed",
                "created_at": "2026-12-10T10:00:00Z",
                "closed_at": "2026-12-11T10:00:00Z",  # >7d old, still inside 30d window
                "author_association": "CONTRIBUTOR",
                "comments": 1,
            },
        ],
        "repos/org/anti-ai-tpl": {
            "stargazers_count": 500,
            "pushed_at": "2026-12-22T10:00:00Z",
            "default_branch": "main",
        },
        "repos/org/anti-ai-tpl/branches/main": {"commit": {"sha": sha_b}},
        "repos/org/anti-ai-tpl/contents/.github/ISSUE_TEMPLATE": [
            {"type": "file", "path": ".github/ISSUE_TEMPLATE/bug.yml"}
        ],
        "repos/org/anti-ai-tpl/contents/.github/ISSUE_TEMPLATE/bug.yml": _b64(
            "We do not accept AI-generated issues."
        ),
        "repos/org/policy-500": {
            "stargazers_count": 300,
            "pushed_at": "2026-12-22T10:00:00Z",
            "default_branch": "main",
        },
        "repos/org/policy-500/branches/main": {"commit": {"sha": sha_b}},
        "repos/org/policy-500/contents/CONTRIBUTING.md": RuntimeError("500 upstream"),
        "repos/org/int-sha": {
            "stargazers_count": 100,
            "pushed_at": "2026-12-22T10:00:00Z",
            "default_branch": "main",
        },
        "repos/org/int-sha/branches/main": {"commit": {"sha": int("1" * 40)}},
        "repos/org/stale-repo": {
            "stargazers_count": 90,
            "pushed_at": "2026-09-01T10:00:00Z",
            "default_branch": "main",
        },
        "repos/org/quiet-ok": {
            "stargazers_count": 20,
            "pushed_at": "2026-12-21T10:00:00Z",
            "default_branch": "main",
            "license": {"spdx_id": "Apache-2.0"},
        },
        "repos/org/quiet-ok/branches/main": {"commit": {"sha": sha_c}},
        "repos/org/quiet-ok/issues?state=closed&per_page=100&sort=updated&direction=desc": [],
    }
    found = scout.scout(
        [".mcp.json"],
        min_stars=15,
        active_days=7,
        exclude=["org/excluded-repo"],
        gh_api=_fake_api(routes),
        now=now,
    )
    assert [c.repo for c in found] == ["org/active-friendly", "org/quiet-ok"]
    assert found[0].ai_policy == "allowed"
    assert found[0].issues_closed_30d == 2  # uses 30d window, excludes state_reason=None
    assert found[0].median_close_hours == 24.0
    assert found[0].score > found[1].score
    assert found[0].head_sha == sha_a


def test_decode_content_rejects_malformed_base64_and_utf8() -> None:
    assert scout._decode_content({"encoding": "base64", "content": "!!!not-base64!!!"}) == (
        False,
        "",
    )
    bad_utf8 = base64.b64encode(b"\xff\xfe").decode("ascii")
    assert scout._decode_content({"encoding": "base64", "content": bad_utf8}) == (False, "")
    assert scout._decode_content({"encoding": "plain", "content": "hello"}) == (False, "")


def test_fail_closed_404_substring_and_timeout_redaction(monkeypatch) -> None:
    import subprocess

    def _timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=["gh", "api", "search/code?q=secret-q"], timeout=25)

    monkeypatch.setattr(subprocess, "run", _timeout)
    try:
        scout.default_gh_api("search/code?q=secret-q")
    except RuntimeError as exc:
        assert "secret-q" not in str(exc)
        assert "timed out" in str(exc)
    else:
        raise AssertionError("expected RuntimeError on timeout")

    called: list[str] = []

    def _api(endpoint: str) -> Any:
        called.append(endpoint)
        if endpoint.startswith("search/code"):
            return {"items": [{"repository": {"full_name": "org/project404"}},
                              {"repository": {"full_name": "../bad"}}]}
        if endpoint == "repos/org/project404":
            return {"stargazers_count": 50, "pushed_at": "2026-12-22T10:00:00Z",
                    "default_branch": "main"}
        if endpoint == "repos/org/project404/branches/main":
            return {"commit": {"sha": "d" * 40}}
        if endpoint.endswith("CONTRIBUTING.md"):
            raise RuntimeError("HTTP 500 on org/project404")
        raise FileNotFoundError(endpoint)

    found = scout.scout([".mcp.json"], gh_api=_api, now=datetime(2026, 12, 24, tzinfo=UTC))
    assert found == []
    assert not any("../bad" in ep for ep in called)

    # Malformed template listing or malformed entry fails closed (returns None)
    for bad_listing in ({"unexpected": True}, [None], [{"type": "file"}]):
        def _bad_tpl(endpoint: str, _val=bad_listing) -> Any:
            if endpoint.endswith("ISSUE_TEMPLATE"):
                return _val
            raise FileNotFoundError(endpoint)

        assert scout._fetch_policy_texts(_bad_tpl, "org/ok") is None


def test_cli_scout_respects_dry_run(tmp_path: Path, monkeypatch) -> None:
    out = tmp_path / "candidates.json"
    monkeypatch.setattr(scout, "scout", lambda *args, **kwargs: [])
    assert cli.main(["scout", "--query", ".mcp.json", "--out", str(out)]) == 0
    assert not out.exists()
    assert cli.main(["--no-dry-run", "scout", "--query", ".mcp.json", "--out", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8")) == []
