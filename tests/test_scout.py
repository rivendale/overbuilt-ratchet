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


def _valid_repo_routes(
    repo: str,
    sha: str,
    *,
    stars: int = 80,
    pushed_at: str = "2026-12-22T10:00:00Z",
    archived: bool = False,
    fork: bool = False,
) -> dict[str, Any]:
    return {
        f"repos/{repo}": {
            "stargazers_count": stars,
            "pushed_at": pushed_at,
            "default_branch": "main",
            "archived": archived,
            "fork": fork,
            "license": {"spdx_id": "MIT"},
        },
        f"repos/{repo}/branches/main": {"commit": {"sha": sha}},
        f"repos/{repo}/issues?state=closed&per_page=100&sort=updated&direction=desc": [],
    }


def test_detect_ai_policy_handles_nuances() -> None:
    assert scout.detect_ai_policy(["Welcome! AI-assisted PRs are welcome."]) == "allowed"
    mixed = ["AI-assisted PRs are welcome", "No AI issues allowed."]
    assert scout.detect_ai_policy(mixed) == "forbidden"
    for phrase in (
        "Do not use AI to open issues.",
        "We do not accept AI-generated issues.",
        "AI-generated reports are not allowed.",
        "AI contributions are not allowed.",
        "AI-generated PRs are disallowed.",
        "No AI-generated content.",
        "Do **not** submit AI-generated PRs.",
        "Please don\u2019t submit AI-generated issues.",
        "No AI allowed.",
        "AI-assisted PRs are not welcome.",
        "AI-generated content is not permitted.",
        "We do not allow AI-generated issues.",
        "AI-generated PRs will be rejected.",
        "AI-generated PRs will not be accepted.",
        "AI-generated issues will not be allowed.",
        "AI-assisted PRs cannot be merged.",
        "Do not use LLMs.",
    ):
        assert scout.detect_ai_policy([phrase]) == "forbidden", f"missed ban: {phrase}"

    # False-positive regressions: must NOT be marked forbidden
    for benign in (
        "No AI experience required to contribute.",
        "No AI API key needed to run tests.",
        "No LLM required to run tests.",
        "No\nAI subscription needed.",
        "Standard open-source README.",
    ):
        assert scout.detect_ai_policy([benign]) == "unknown", f"false positive: {benign}"


def test_scout_filters_ranks_and_fails_closed() -> None:
    now = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
    sha_a, sha_b, sha_c = "a" * 40, "b" * 40, "c" * 40
    routes: dict[str, Any] = {
        "search/code?q=.mcp.json&per_page=20": {
            "items": [
                {"repository": {"full_name": "org/active-friendly"}},
                {"repository": {"full_name": "org/active-friendly"}},  # duplicate hit
                {"repository": {"full_name": "org/anti-ai-tpl"}},
                {"repository": {"full_name": "org/anti-ai-github-contrib"}},
                {"repository": {"full_name": "org/anti-ai-hash-tpl"}},
                {"repository": {"full_name": "org/policy-500"}},
                {"repository": {"full_name": "org/int-sha"}},
                {"repository": {"full_name": "org/stale-repo"}},
                {"repository": {"full_name": "org/excluded-repo"}},
                {"repository": {"full_name": "org/archived-repo"}},
                {"repository": {"full_name": "org/fork-repo"}},
                {"repository": {"full_name": "org/low-stars"}},
                {"repository": {"full_name": "../bad"}},
                {"repository": {"full_name": "org/.."}},
                {"repository": {"full_name": "org/quiet-ok"}},
            ]
        },
        # Fully valid routes for every rejected repo so only the filter under test removes it
        **_valid_repo_routes("org/stale-repo", sha_b, pushed_at="2026-09-01T10:00:00Z"),
        **_valid_repo_routes("org/excluded-repo", sha_b),
        **_valid_repo_routes("org/archived-repo", sha_b, archived=True),
        **_valid_repo_routes("org/fork-repo", sha_b, fork=True),
        **_valid_repo_routes("org/low-stars", sha_b, stars=5),
        **_valid_repo_routes(
            "org/active-friendly", sha_a, stars=120, pushed_at="2026-12-20T10:00:00"
        ),
        **_valid_repo_routes("org/anti-ai-tpl", sha_b, stars=500),
        **_valid_repo_routes("org/anti-ai-github-contrib", sha_b, stars=400),
        **_valid_repo_routes("org/anti-ai-hash-tpl", sha_b, stars=350),
        **_valid_repo_routes("org/policy-500", sha_b, stars=300),
        **_valid_repo_routes("org/int-sha", sha_b, stars=100),
        **_valid_repo_routes("org/quiet-ok", sha_c, stars=20, pushed_at="2026-12-21T10:00:00Z"),
        "repos/org/active-friendly/contents/CONTRIBUTING.md": _b64(
            "AI-assisted contributions are welcome."
        ),
        "repos/org/active-friendly/issues?state=closed&per_page=100&sort=updated&direction=desc": [
            {
                "state_reason": "completed",
                "created_at": "2026-12-18T10:00:00Z",
                "closed_at": "2026-12-19T10:00:00Z",
                "updated_at": "2026-12-19T10:00:00Z",
                "author_association": "NONE",
                "comments": 2,
            },
            {
                "state_reason": None,
                "created_at": "2026-12-18T10:00:00Z",
                "closed_at": "2026-12-19T10:00:00Z",
                "updated_at": "2026-12-19T10:00:00Z",
                "author_association": "NONE",
                "comments": 1,
            },
            {
                "state_reason": "completed",
                "created_at": "2026-12-10T10:00:00Z",
                "closed_at": "2026-12-11T10:00:00Z",
                "updated_at": "2026-12-11T10:00:00Z",
                "author_association": "CONTRIBUTOR",
                "comments": 1,
            },
        ],
        "repos/org/anti-ai-tpl/contents/.github/ISSUE_TEMPLATE": [
            {"type": "file", "path": ".github/ISSUE_TEMPLATE/bug.yml"}
        ],
        "repos/org/anti-ai-tpl/contents/.github/ISSUE_TEMPLATE/bug.yml": _b64(
            "We do not accept AI-generated issues."
        ),
        "repos/org/anti-ai-github-contrib/contents/.github/CONTRIBUTING.md": _b64(
            "AI contributions are not allowed."
        ),
        "repos/org/anti-ai-hash-tpl/contents/.github/ISSUE_TEMPLATE": [
            {"type": "file", "path": ".github/ISSUE_TEMPLATE/c#-bug.md"}
        ],
        "repos/org/anti-ai-hash-tpl/contents/.github/ISSUE_TEMPLATE/c%23-bug.md": _b64(
            "No AI-generated content."
        ),
        "repos/org/policy-500/contents/CONTRIBUTING.md": RuntimeError("500 upstream"),
        "repos/org/int-sha/branches/main": {"commit": {"sha": int("1" * 40)}},
    }
    requested: list[str] = []

    def _tracking_api(endpoint: str) -> Any:
        requested.append(endpoint)
        return _fake_api(routes)(endpoint)

    found = scout.scout(
        [".mcp.json"],
        min_stars=15,
        active_days=7,
        exclude=["org/excluded-repo"],
        gh_api=_tracking_api,
        now=now,
    )
    assert [c.repo for c in found] == ["org/active-friendly", "org/quiet-ok"]
    assert not any("../bad" in ep or "org/.." in ep for ep in requested)
    assert found[0].ai_policy == "allowed"
    assert found[0].issues_closed_30d == 2
    assert found[0].median_close_hours == 24.0
    assert found[0].score > found[1].score
    assert found[0].head_sha == sha_a


def test_issue_stats_paginates_past_prs_and_fails_on_error() -> None:
    now = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
    sha = "e" * 40
    pr_page = [
        {"pull_request": {"url": "x"}, "updated_at": "2026-12-23T00:00:00Z"}
        for _ in range(100)
    ]
    issue_page = [
        {
            "state_reason": "completed",
            "created_at": "2026-12-20T00:00:00Z",
            "closed_at": "2026-12-20T12:00:00Z",
            "updated_at": "2026-12-20T12:00:00Z",
            "author_association": "NONE",
            "comments": 1,
        }
    ]
    routes = {
        "search/code?q=ok&per_page=20": {"items": [{"repository": {"full_name": "org/pr-heavy"}}]},
        "search/code?q=fail&per_page=20": RuntimeError("rate limited"),
        **_valid_repo_routes("org/pr-heavy", sha),
        "repos/org/pr-heavy/issues?state=closed&per_page=100&sort=updated&direction=desc": pr_page,
        "repos/org/pr-heavy/issues?state=closed&per_page=100&sort=updated&direction=desc&page=2": (
            issue_page
        ),
    }
    found = scout.scout(["fail", "ok"], gh_api=_fake_api(routes), now=now)
    assert len(found) == 1
    assert found[0].issues_closed_30d == 1
    assert found[0].median_close_hours == 12.0

    # Issue endpoint failure on page 1 or page 2 excludes the failing repo (never scores 0)
    routes_with_healthy = {
        **routes,
        "search/code?q=ok&per_page=20": {
            "items": [
                {"repository": {"full_name": "org/pr-heavy"}},
                {"repository": {"full_name": "org/healthy"}},
            ]
        },
        **_valid_repo_routes("org/healthy", "f" * 40),
    }
    routes_p1_err = {
        **routes_with_healthy,
        "repos/org/pr-heavy/issues?state=closed&per_page=100&sort=updated&direction=desc": (
            RuntimeError("502 bad gateway")
        ),
    }
    assert [c.repo for c in scout.scout(["ok"], gh_api=_fake_api(routes_p1_err), now=now)] == [
        "org/healthy"
    ]

    routes_p2_err = {
        **routes_with_healthy,
        "repos/org/pr-heavy/issues?state=closed&per_page=100&sort=updated&direction=desc&page=2": (
            RuntimeError("502 bad gateway")
        ),
    }
    assert [c.repo for c in scout.scout(["ok"], gh_api=_fake_api(routes_p2_err), now=now)] == [
        "org/healthy"
    ]

    # When search succeeds but EVERY discovered repo fails API checks, raise RuntimeError
    routes_all_repo_err = {
        "search/code?q=ok&per_page=20": {"items": [{"repository": {"full_name": "org/pr-heavy"}}]},
        "repos/org/pr-heavy": RuntimeError("rate limit exceeded"),
    }
    try:
        scout.scout(["ok"], gh_api=_fake_api(routes_all_repo_err), now=now)
    except RuntimeError as exc:
        assert "failed API checks" in str(exc)
    else:
        raise AssertionError("expected RuntimeError when all repos fail API checks")

    # When EVERY search query fails, scout raises RuntimeError instead of returning []
    try:
        scout.scout(["fail"], gh_api=_fake_api(routes), now=now)
    except RuntimeError as exc:
        assert "all 1 search" in str(exc)
    else:
        raise AssertionError("expected RuntimeError when all queries fail")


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

    # Malformed template listing or malformed entry fails closed (returns None)
    for bad_listing in ({"unexpected": True}, [None], [{"type": "file"}]):
        def _bad_tpl(endpoint: str, _val=bad_listing) -> Any:
            if endpoint.endswith("ISSUE_TEMPLATE"):
                return _val
            raise FileNotFoundError(endpoint)

        assert scout._fetch_policy_texts(_bad_tpl, "org/ok") is None

    # A listed template that returns 404 must fail closed (not silently ignored)
    def _missing_listed(endpoint: str) -> Any:
        if endpoint.endswith("ISSUE_TEMPLATE"):
            return [{"type": "file", "path": ".github/ISSUE_TEMPLATE/bug.md"}]
        raise FileNotFoundError(endpoint)

    assert scout._fetch_policy_texts(_missing_listed, "org/ok") is None


def test_cli_scout_respects_dry_run_and_handles_errors(tmp_path: Path, monkeypatch) -> None:
    out = tmp_path / "candidates.json"
    monkeypatch.setattr(scout, "scout", lambda *args, **kwargs: [])
    assert cli.main(["scout", "--query", ".mcp.json", "--out", str(out)]) == 0
    assert not out.exists()
    assert cli.main(["--no-dry-run", "scout", "--query", ".mcp.json", "--out", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8")) == []

    monkeypatch.undo()

    def _missing_gh(endpoint: str) -> Any:
        raise RuntimeError("gh CLI not found in PATH")

    monkeypatch.setattr(scout, "default_gh_api", _missing_gh)
    assert cli.main(["scout", "--query", ".mcp.json"]) == 1
