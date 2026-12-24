"""Offline fixture tests for Stage 2a scan (zero network calls)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from overbuilt_ratchet import cli, runner
from overbuilt_ratchet.models import CandidateRepo


def _make_local_repo(repo_dir: Path) -> str:
    """Create a real single-commit local git repo with CI workflows, Dockerfile, and a symlink."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    wf_dir = repo_dir / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    sha_pin = "a" * 40
    (wf_dir / "ci.yml").write_text(
        "\n".join(
            [
                "name: ci",
                "on: push",
                "permissions:",
                "  contents: read",
                "jobs:",
                "# comment at col 0 inside jobs must not end block",
                "    test:",
                "        runs-on: ubuntu-latest",
                "        timeout-minutes: 10",
                "        steps:",
                f"            - uses: actions/checkout@{sha_pin}",
                "            - uses: actions/setup-python@v5",
                "    step_only_timeout:",
                "        runs-on: ubuntu-latest",
                "        steps:",
                "            - run: echo hi",
                "              timeout-minutes: 5",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    digest = "b" * 64
    (repo_dir / "Dockerfile").write_text(
        f"FROM scratch AS build\n"
        f"FROM build\n"
        f"FROM python:3.12@sha256:{digest} AS base\n"
        f"FROM alpine:3.20\n",
        encoding="utf-8",
    )
    (repo_dir / "escape.txt").symlink_to("/etc/passwd")
    (repo_dir / "config.py").write_text(
        'TOKEN = "ghp_1234567890abcdef1234567890abcdef"\n',
        encoding="utf-8",
    )
    env = {
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@local",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@local",
    }
    subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "init", "-q"], cwd=repo_dir, check=True
    )
    subprocess.run(["git", "add", "-A"], cwd=repo_dir, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo_dir, env=env, check=True)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_dir, text=True).strip()


def _local_git_factory(src_repo: Path):
    def _local_git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        rewritten = [
            str(src_repo) if a.startswith("https://github.com/") else a
            for a in args
        ]
        env = {
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@local",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@local",
        }
        return subprocess.run(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "protocol.file.allow=always",
                *rewritten,
            ],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    return _local_git


def test_scan_verifies_redacts_dedupes_computes_posture_and_cleans_up(tmp_path: Path) -> None:
    src_repo = tmp_path / "upstream"
    sha = _make_local_repo(src_repo)
    workdir = tmp_path / "work"
    observed_bases: list[str] = []

    def _fake_overbuilt(clone_dir: Path, base_commit: str) -> dict[str, Any]:
        observed_bases.append(base_commit)
        return {
            "findings": [
                {
                    "kind": "unpinned_action",
                    "file": ".github/workflows/ci.yml",
                    "line": 12,
                    "detail": "unpinned GitHub Action 'actions/setup-python@v5'",
                },
                {
                    "kind": "unpinned_dockerfile_base",
                    "file": "Dockerfile",
                    "line": 4,
                    "detail": "unpinned Dockerfile base image 'alpine:3.20'",
                },
                {
                    "kind": "hardcoded_secret",
                    "file": "config.py",
                    "line": 1,
                    "detail": "possible secret detected: sk_live_should_never_leak",
                },
                {
                    "kind": "unpinned_action",
                    "file": ".github/workflows/ci.yml",
                    "line": 1,
                    "detail": "unpinned GitHub Action 'actions/setup-python@v5' on wrong line",
                },
                {
                    "kind": "bad_path",
                    "file": "../outside.txt",
                    "line": 1,
                    "detail": "path traversal must be rejected",
                },
                {
                    "kind": "symlink_finding",
                    "file": "escape.txt",
                    "line": 1,
                    "detail": "symlink must be rejected",
                },
                {
                    "kind": "oob_line",
                    "file": "Dockerfile",
                    "line": 999,
                    "detail": "out-of-bounds line must be rejected",
                },
            ]
        }

    def _fake_issues(endpoint: str) -> list[dict[str, Any]]:
        if "page=2" in endpoint:
            return []
        return [
            {
                "title": "Pin unpinned action in .github/workflows/ci.yml",
                "body": "Existing open issue for unpinned_action",
            },
            {
                "title": "Update Dockerfile docs",
                "body": "Rewrite build stage explanations and examples.",
            },
            {
                "title": "Ignore PR mentioning Dockerfile unpinned_dockerfile_base",
                "body": "PRs are not issues",
                "pull_request": {"url": "https://example.com/pr/1"},
            },
        ]

    cands = [
        CandidateRepo(repo="org/forbidden", default_branch="main", head_sha=sha, stars=100,
                      ai_policy="forbidden"),
        CandidateRepo(repo="../bad", default_branch="main", head_sha=sha, stars=100),
        CandidateRepo(repo="org/bad\n", default_branch="main", head_sha=sha, stars=100),
        CandidateRepo(repo="org/bad-sha", default_branch="main", head_sha=sha + "\n", stars=100),
        CandidateRepo(repo="org/good", default_branch="main", head_sha=sha, stars=50,
                      license="MIT", ai_policy="allowed", score=42.5),
    ]
    results = runner.scan(
        cands,
        workdir=workdir,
        top=5,
        git_runner=_local_git_factory(src_repo),
        overbuilt_runner=_fake_overbuilt,
        gh_runner=_fake_issues,
    )
    assert len(results) == 1
    assert len(observed_bases) == 1 and len(observed_bases[0]) == 40
    res = results[0]
    assert res["repo"] == "org/good"
    assert res["issue_dedupe_status"] == "ok"
    assert res["deduped_count"] == 1
    assert res["deduped_findings"][0]["kind"] == "unpinned_action"
    kinds = [f["kind"] for f in res["verified_findings"]]
    assert "unpinned_dockerfile_base" in kinds  # NOT suppressed by "Update Dockerfile docs"
    secret_f = next(f for f in res["verified_findings"] if f["kind"] == "hardcoded_secret")
    assert secret_f["excerpt"] == "[redacted]"
    assert secret_f["detail"] == "[redacted secret finding]"
    assert "ghp_" not in json.dumps(res)
    assert "sk_live_" not in json.dumps(res)
    assert res["unverified_count"] == 4  # traversal + symlink + oob + wrong-line subject mismatch
    # Stage alias `FROM build` is NOT counted as unpinned external image, and step-level timeout
    # does NOT count as a job-level timeout!
    assert res["posture"] == {
        "sha_pinned_actions": 1,
        "unpinned_actions": 1,
        "workflows_with_permissions": 1,
        "workflows_total": 1,
        "jobs_with_timeout": 1,
        "jobs_total": 2,
        "digest_pinned_docker_froms": 1,
        "unpinned_docker_froms": 1,
    }
    assert list(workdir.iterdir()) == []


def test_posture_rejects_symlinked_github_parent(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    (outside / "workflows").mkdir(parents=True)
    (outside / "workflows" / "leak.yml").write_text("uses: a/b@v1\n", encoding="utf-8")
    clone = tmp_path / "clone"
    clone.mkdir()
    (clone / ".github").symlink_to(outside)
    assert runner.compute_posture(clone)["workflows_total"] == 0


def test_scan_raises_on_total_failure_and_marks_unavailable_issues(tmp_path: Path) -> None:
    src_repo = tmp_path / "upstream"
    sha = _make_local_repo(src_repo)
    workdir = tmp_path / "work"

    def _boom_overbuilt(clone_dir: Path, base_commit: str) -> dict[str, Any]:
        raise RuntimeError("overbuilt missing")

    cand = CandidateRepo(repo="org/one", default_branch="main", head_sha=sha, stars=20)
    with pytest.raises(RuntimeError, match="all 1 scan"):
        runner.scan(
            [cand],
            workdir=workdir,
            git_runner=_local_git_factory(src_repo),
            overbuilt_runner=_boom_overbuilt,
            gh_runner=lambda ep: [],
        )
    assert list(workdir.iterdir()) == []

    # Issue API outage marks issue_dedupe_status as unavailable instead of silent ok
    res = runner.scan(
        [cand],
        workdir=workdir,
        git_runner=_local_git_factory(src_repo),
        overbuilt_runner=lambda d, b: {"findings": []},
        gh_runner=lambda ep: (_ for _ in ()).throw(RuntimeError("gh down")),
    )
    assert res[0]["issue_dedupe_status"] == "unavailable"

    # Five full pages of issues/PRs marks issue_dedupe_status as truncated
    full_page = [{"title": f"issue {i}", "body": ""} for i in range(100)]
    res_trunc = runner.scan(
        [cand],
        workdir=workdir,
        git_runner=_local_git_factory(src_repo),
        overbuilt_runner=lambda d, b: {"findings": []},
        gh_runner=lambda ep: full_page,
    )
    assert res_trunc[0]["issue_dedupe_status"] == "truncated"


def test_cli_scan_respects_dry_run_and_preserves_output_on_error(
    tmp_path: Path, monkeypatch
) -> None:
    cand_file = tmp_path / "candidates.json"
    out_file = tmp_path / "scan.json"
    cand_file.write_text(
        json.dumps(
            [{"repo": "org/a", "head_sha": "a" * 40, "default_branch": "main", "stars": 20}]
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        runner,
        "scan",
        lambda cands, **kw: [
            {
                "repo": cands[0].repo,
                "head_sha": cands[0].head_sha,
                "verified_findings": [],
                "deduped_count": 0,
                "unverified_count": 0,
            }
        ],
    )
    assert cli.main(["scan", str(cand_file), "--out", str(out_file)]) == 0
    assert not out_file.exists()
    assert cli.main(["--no-dry-run", "scan", str(cand_file), "--out", str(out_file)]) == 0
    assert json.loads(out_file.read_text(encoding="utf-8"))[0]["repo"] == "org/a"

    # Total scan failure returns exit 1 and leaves existing scan.json intact
    monkeypatch.setattr(
        runner,
        "scan",
        lambda cands, **kw: (_ for _ in ()).throw(RuntimeError("all scans failed")),
    )
    assert cli.main(["--no-dry-run", "scan", str(cand_file), "--out", str(out_file)]) == 1
    assert json.loads(out_file.read_text(encoding="utf-8"))[0]["repo"] == "org/a"
