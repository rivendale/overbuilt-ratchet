"""Stage 2a: scan.

Shallow-clone shortlisted repos at their pinned 40-char head SHA into an isolated temp dir,
build a synthetic commit parented on the empty tree, and run `overbuilt audit --json` read-only.
Never execute code, install hooks, or run package scripts from a scanned repo.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from overbuilt_ratchet.models import CandidateRepo

EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_ISSUE_PAGES = 5

_SAFE_PART_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA_ACTION_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^\s#@'\"]+)?@[0-9a-f]{40}$")
_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^'\"\s#]+)['\"]?", re.MULTILINE)
_TOP_PERMS_RE = re.compile(r"^permissions\s*:", re.MULTILINE)
_JOB_KEY_RE = re.compile(r"^(\s+)([A-Za-z0-9_-]+):\s*(?:#.*)?$")
_DOCKER_FROM_RE = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+([A-Za-z0-9_.-]+))?",
    re.IGNORECASE | re.MULTILINE,
)
_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$", re.IGNORECASE)
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_SECRET_KIND_RE = re.compile(r"(secret|token|key|credential|password|private|auth)", re.IGNORECASE)
_SECRET_VALUE_RE = re.compile(
    r"(?:"
    r"gh[pousr]_[A-Za-z0-9]{16,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|sk-[A-Za-z0-9_-]{16,}"
    r"|sk_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|-----BEGIN [A-Z ]+PRIVATE KEY-----"
    r"|(?i:bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}"
    r")"
)

GitRunner = Callable[[list[str], Path], subprocess.CompletedProcess[str]]
OverbuiltRunner = Callable[[Path, str], dict[str, Any]]
GhRunner = Callable[[str], Any]

_SAFE_GIT_FLAGS: tuple[str, ...] = (
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.autocrlf=false",
    "-c",
    "core.symlinks=false",
    "-c",
    "protocol.file.allow=never",
    "-c",
    "filter.lfs.smudge=",
    "-c",
    "filter.lfs.clean=",
    "-c",
    "filter.lfs.process=",
)


def _sanitized_git_env() -> dict[str, str]:
    """Return a clean environment stripped of inherited GIT_* overrides."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "overbuilt-ratchet",
            "GIT_AUTHOR_EMAIL": "scan@local",
            "GIT_COMMITTER_NAME": "overbuilt-ratchet",
            "GIT_COMMITTER_EMAIL": "scan@local",
        }
    )
    return env


def _is_safe_repo(full_name: str) -> bool:
    parts = full_name.split("/")
    if len(parts) != 2:
        return False
    return all(
        part not in ("", ".", "..") and _SAFE_PART_RE.fullmatch(part) is not None
        for part in parts
    )


def _clean_excerpt(text: str, limit: int = 160) -> str:
    redacted = _SECRET_VALUE_RE.sub("[redacted]", text)
    cleaned = _CTRL_RE.sub(" ", redacted).strip()
    return cleaned[:limit]


def _read_bounded_text(path: Path) -> str | None:
    """Read a regular file up to _MAX_FILE_BYTES without loading huge blobs."""
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        with path.open("rb") as fh:
            raw = fh.read(_MAX_FILE_BYTES + 1)
        if len(raw) > _MAX_FILE_BYTES:
            return None
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None


def default_git_runner(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    """Run git with non-executing safety flags, clean env, and bounded timeout."""
    return subprocess.run(
        ["git", *_SAFE_GIT_FLAGS, *args],
        cwd=str(cwd),
        env=_sanitized_git_env(),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def default_overbuilt_runner(clone_dir: Path, base_commit: str) -> dict[str, Any]:
    """Run `overbuilt audit --json --base <base_commit>` read-only inside clone_dir."""
    proc = subprocess.run(
        ["overbuilt", "audit", "--json", "--base", base_commit],
        cwd=str(clone_dir),
        env=_sanitized_git_env(),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if proc.returncode not in (0, 1):
        detail = _clean_excerpt(proc.stderr or proc.stdout or "", limit=200)
        raise RuntimeError(f"overbuilt audit failed ({proc.returncode}): {detail}")
    if not proc.stdout.strip():
        raise RuntimeError("overbuilt audit returned empty output")
    parsed = json.loads(proc.stdout)
    if not isinstance(parsed, dict) or not isinstance(parsed.get("findings"), list):
        raise RuntimeError("overbuilt audit returned malformed JSON schema")
    return parsed


def default_gh_issues(endpoint: str) -> Any:
    """Read issues via `gh api` (read-only)."""
    proc = subprocess.run(
        ["gh", "api", endpoint],
        capture_output=True,
        text=True,
        timeout=25,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"gh api failed ({proc.returncode}) for {endpoint.split('?', 1)[0]}")
    return json.loads(proc.stdout) if proc.stdout.strip() else []


def load_candidates(path: Path) -> list[CandidateRepo]:
    """Load and validate a candidates.json file produced by `scout`."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError(f"{path}: expected a JSON array of candidates")
    out: list[CandidateRepo] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        repo = item.get("repo")
        sha = item.get("head_sha")
        branch = item.get("default_branch") or "main"
        stars = item.get("stars", 0)
        if not isinstance(repo, str) or not isinstance(sha, str):
            continue
        if not isinstance(branch, str) or not isinstance(stars, int) or isinstance(stars, bool):
            continue
        policy = item.get("ai_policy", "unknown")
        if policy not in ("allowed", "unknown", "forbidden"):
            policy = "unknown"
        closed = item.get("issues_closed_30d", 0)
        if not isinstance(closed, int) or isinstance(closed, bool):
            closed = 0
        med = item.get("median_close_hours")
        if med is not None and (isinstance(med, bool) or not isinstance(med, (int, float))):
            med = None
        score = item.get("score", 0.0)
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            score = 0.0
        lic = item.get("license")
        out.append(
            CandidateRepo(
                repo=repo,
                default_branch=branch,
                head_sha=sha,
                stars=stars,
                license=lic if isinstance(lic, str) else None,
                issues_closed_30d=closed,
                median_close_hours=float(med) if med is not None else None,
                ai_policy=policy,
                score=float(score),
            )
        )
    return out


def _safe_clone_entry(clone_root: Path, rel_path: str, *, want_dir: bool = False) -> Path | None:
    """Resolve rel_path strictly inside clone_root, rejecting traversal and any symlink."""
    if not rel_path or rel_path.startswith(("/", "\\")) or "\\" in rel_path:
        return None
    root_resolved = clone_root.resolve()
    try:
        cur = clone_root
        for part in Path(rel_path).parts:
            if part in ("", "."):
                continue
            if part == "..":
                return None
            cur = cur / part
            if cur.is_symlink():
                return None
        resolved = cur.resolve()
    except OSError:
        return None
    if root_resolved not in resolved.parents or ".git" in resolved.relative_to(root_resolved).parts:
        return None
    if want_dir:
        return resolved if resolved.is_dir() else None
    return resolved if resolved.is_file() else None


_QUOTED_SUBJECT_RE = re.compile(r"'([^'\n]{2,120})'")


def verify_finding(
    clone_root: Path, finding: Any, *, line_cache: dict[Path, list[str] | None] | None = None
) -> dict[str, Any] | None:
    """Verify an overbuilt finding against actual file lines inside clone_root."""
    if not isinstance(finding, dict):
        return None
    rel_file = finding.get("file")
    kind = finding.get("kind")
    detail = finding.get("detail")
    line = finding.get("line")
    if not isinstance(rel_file, str) or not isinstance(kind, str) or not isinstance(detail, str):
        return None
    target = _safe_clone_entry(clone_root, rel_file)
    if target is None:
        return None

    if line_cache is not None and target in line_cache:
        lines = line_cache[target]
    else:
        text = _read_bounded_text(target)
        lines = text.splitlines() if text is not None else None
        if line_cache is not None:
            line_cache[target] = lines
    if lines is None:
        return None

    is_secret = bool(_SECRET_KIND_RE.search(kind))
    excerpt = ""
    verification = "location_only"
    if line is not None:
        if not isinstance(line, int) or isinstance(line, bool) or line < 1 or line > len(lines):
            return None
        raw_line = lines[line - 1]
        if is_secret:
            excerpt = "[redacted]"
            verification = "content_redacted"
        else:
            subj_match = _QUOTED_SUBJECT_RE.search(detail)
            if kind in ("unpinned_action", "unpinned_dockerfile_base"):
                if not subj_match or subj_match.group(1).lower() not in raw_line.lower():
                    return None
                verification = "content_matched"
            elif subj_match and subj_match.group(1).lower() in raw_line.lower():
                verification = "content_matched"
            excerpt = _clean_excerpt(raw_line)

    safe_detail = "[redacted secret finding]" if is_secret else _clean_excerpt(detail, limit=240)
    return {
        "kind": kind,
        "file": rel_file.replace("\\", "/"),
        "line": line,
        "detail": safe_detail,
        "excerpt": excerpt,
        "verification": verification,
    }


def _fetch_issues_paginated(gh_runner: GhRunner, repo: str) -> tuple[list[dict[str, Any]], str]:
    """Fetch open/closed issues (not PRs) across up to _MAX_ISSUE_PAGES pages."""
    issues: list[dict[str, Any]] = []
    truncated = False
    try:
        for page in range(1, _MAX_ISSUE_PAGES + 1):
            suffix = f"&page={page}" if page > 1 else ""
            rows = gh_runner(f"repos/{repo}/issues?state=all&per_page=100{suffix}")
            if not isinstance(rows, list):
                return [], "unavailable"
            if not rows:
                break
            for row in rows:
                if isinstance(row, dict) and "pull_request" not in row:
                    issues.append(row)
            if len(rows) < 100:
                break
            if page == _MAX_ISSUE_PAGES:
                truncated = True
    except Exception as exc:
        print(f"scan: issue dedupe unavailable for {repo} ({exc})", file=sys.stderr)
        return [], "unavailable"
    return issues, "truncated" if truncated else "ok"


def _dedupe_findings(
    verified: list[dict[str, Any]], issues: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split findings into (unique, deduped) against open and closed repo issues (not PRs)."""
    issue_texts: list[str] = []
    for item in issues:
        if not isinstance(item, dict) or "pull_request" in item:
            continue
        title = str(item.get("title") or "")
        body = str(item.get("body") or "")
        issue_texts.append(f"{title}\n{body}".lower())

    unique: list[dict[str, Any]] = []
    deduped: list[dict[str, Any]] = []
    for finding in verified:
        fpath = finding["file"].lower()
        kind_low = finding["kind"].lower()
        kind_spaced = kind_low.replace("_", " ")
        tokens = [t for t in re.split(r"[^a-z0-9]+", kind_spaced) if len(t) >= 4]
        matched = False
        for text in issue_texts:
            if fpath not in text:
                continue
            # Require exact kind OR all significant kind tokens (avoids matching just "dockerfile").
            if (
                kind_low in text
                or kind_spaced in text
                or (tokens and all(t in text for t in tokens))
            ):
                matched = True
                break
        if matched:
            deduped.append(finding)
        else:
            unique.append(finding)
    return unique, deduped


def _count_jobs_and_timeouts(text: str) -> tuple[int, int]:
    """Count jobs and direct job-level timeout-minutes (ignores step-level timeouts)."""
    jobs_total = 0
    jobs_timeout = 0
    in_jobs = False
    job_indent: int | None = None
    job_child_indent: int | None = None
    cur_has_timeout = False
    in_job = False

    def _flush() -> None:
        nonlocal jobs_total, jobs_timeout, cur_has_timeout, in_job, job_child_indent
        if in_job:
            jobs_total += 1
            if cur_has_timeout:
                jobs_timeout += 1
            cur_has_timeout = False
            in_job = False
            job_child_indent = None

    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            _flush()
            in_jobs = stripped.startswith("jobs:")
            job_indent = None
            continue
        if not in_jobs:
            continue
        m = _JOB_KEY_RE.match(raw)
        if m and (job_indent is None or indent == job_indent):
            _flush()
            job_indent = indent
            in_job = True
            job_child_indent = None
            cur_has_timeout = False
        elif in_job and job_indent is not None and indent > job_indent:
            if job_child_indent is None or indent < job_child_indent:
                job_child_indent = indent
            if indent == job_child_indent and re.match(r"^\s+timeout-minutes\s*:", raw):
                cur_has_timeout = True
    _flush()
    return jobs_total, jobs_timeout


def compute_posture(clone_root: Path) -> dict[str, int]:
    """Deterministically measure positive CI & container pinning posture inside clone_root."""
    sha_pinned = 0
    unpinned_actions = 0
    wf_total = 0
    wf_perms = 0
    jobs_total = 0
    jobs_timeout = 0
    docker_pinned = 0
    docker_unpinned = 0

    wf_dir = _safe_clone_entry(clone_root, ".github/workflows", want_dir=True)
    if wf_dir is not None:
        for entry in sorted(wf_dir.iterdir()):
            if entry.is_symlink() or not entry.is_file():
                continue
            if entry.suffix.lower() not in (".yml", ".yaml"):
                continue
            text = _read_bounded_text(entry)
            if text is None:
                continue
            wf_total += 1
            if _TOP_PERMS_RE.search(text):
                wf_perms += 1
            for match in _USES_RE.finditer(text):
                ref = match.group(1)
                if ref.startswith(("./", "docker://")):
                    continue
                if _SHA_ACTION_RE.fullmatch(ref):
                    sha_pinned += 1
                else:
                    unpinned_actions += 1
            jt, jto = _count_jobs_and_timeouts(text)
            jobs_total += jt
            jobs_timeout += jto

    root_resolved = clone_root.resolve()
    for dirpath, dirnames, filenames in os.walk(clone_root, followlinks=False):
        dp = Path(dirpath)
        dirnames[:] = [
            d for d in sorted(dirnames) if d != ".git" and not (dp / d).is_symlink()
        ]
        for fname in sorted(filenames):
            low = fname.lower()
            if not (
                low == "dockerfile"
                or low.startswith("dockerfile.")
                or low.endswith(".dockerfile")
            ):
                continue
            p = dp / fname
            if p.is_symlink():
                continue
            try:
                if root_resolved not in p.resolve().parents:
                    continue
            except OSError:
                continue
            text = _read_bounded_text(p)
            if text is None:
                continue
            aliases: set[str] = set()
            for match in _DOCKER_FROM_RE.finditer(text):
                image = match.group(1).strip()
                alias = match.group(2)
                img_low = image.lower()
                if img_low != "scratch" and img_low not in aliases:
                    if _DIGEST_RE.search(image):
                        docker_pinned += 1
                    else:
                        docker_unpinned += 1
                if alias:
                    aliases.add(alias.lower())

    return {
        "sha_pinned_actions": sha_pinned,
        "unpinned_actions": unpinned_actions,
        "workflows_with_permissions": wf_perms,
        "workflows_total": wf_total,
        "jobs_with_timeout": jobs_timeout,
        "jobs_total": jobs_total,
        "digest_pinned_docker_froms": docker_pinned,
        "unpinned_docker_froms": docker_unpinned,
    }


def _scan_one(
    candidate: CandidateRepo,
    workdir: Path,
    *,
    git_runner: GitRunner,
    overbuilt_runner: OverbuiltRunner,
    gh_runner: GhRunner,
) -> dict[str, Any]:
    clone_dir = Path(tempfile.mkdtemp(prefix="ratchet-scan-", dir=str(workdir)))
    try:
        origin_url = f"https://github.com/{candidate.repo}.git"
        for cmd in (
            ["init", "-q"],
            ["remote", "add", "origin", origin_url],
            ["fetch", "--depth", "1", "origin", candidate.head_sha],
            ["checkout", "--detach", "-q", "FETCH_HEAD"],
        ):
            proc = git_runner(cmd, clone_dir)
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout or "").strip()[:200]
                raise RuntimeError(f"git {' '.join(cmd[:2])} failed: {detail}")

        # Build a synthetic commit from the fetched tree parented on the empty tree so shallow
        # boundaries never block `git merge-base` inside `overbuilt audit`.
        ct = git_runner(["commit-tree", EMPTY_TREE_SHA, "-m", "empty"], clone_dir)
        empty_commit = ct.stdout.strip()
        if ct.returncode != 0 or not _SHA40_RE.fullmatch(empty_commit):
            raise RuntimeError("git commit-tree failed for empty base")

        syn = git_runner(
            ["commit-tree", "HEAD^{tree}", "-p", empty_commit, "-m", "scan"], clone_dir
        )
        syn_commit = syn.stdout.strip()
        if syn.returncode != 0 or not _SHA40_RE.fullmatch(syn_commit):
            raise RuntimeError("git commit-tree failed for synthetic scan commit")

        co = git_runner(["checkout", "--detach", "-q", syn_commit], clone_dir)
        if co.returncode != 0:
            raise RuntimeError("git checkout failed for synthetic scan commit")

        mb = git_runner(["merge-base", empty_commit, "HEAD"], clone_dir)
        if mb.returncode != 0 or mb.stdout.strip() != empty_commit:
            raise RuntimeError("merge-base verification against empty commit failed")

        audit = overbuilt_runner(clone_dir, empty_commit)
        if not isinstance(audit, dict) or not isinstance(audit.get("findings"), list):
            raise RuntimeError("overbuilt audit returned invalid payload")
        raw_findings = audit["findings"]

        line_cache: dict[Path, list[str] | None] = {}
        verified: list[dict[str, Any]] = []
        unverified_count = 0
        for item in raw_findings:
            checked = verify_finding(clone_dir, item, line_cache=line_cache)
            if checked is None:
                unverified_count += 1
            else:
                verified.append(checked)

        issues, dedupe_status = _fetch_issues_paginated(gh_runner, candidate.repo)
        unique, deduped = _dedupe_findings(verified, issues)
        posture = compute_posture(clone_dir)
        return {
            "repo": candidate.repo,
            "head_sha": candidate.head_sha,
            "license": candidate.license,
            "score": candidate.score,
            "posture": posture,
            "issue_dedupe_status": dedupe_status,
            "verified_findings": unique,
            "deduped_findings": deduped,
            "deduped_count": len(deduped),
            "unverified_count": unverified_count,
        }
    finally:
        try:
            shutil.rmtree(clone_dir)
        except OSError as exc:
            print(f"scan: failed to remove temp dir {clone_dir} ({exc})", file=sys.stderr)


def scan(
    candidates: list[CandidateRepo],
    *,
    workdir: Path,
    top: int = 10,
    git_runner: GitRunner | None = None,
    overbuilt_runner: OverbuiltRunner | None = None,
    gh_runner: GhRunner | None = None,
) -> list[dict[str, Any]]:
    """Run overbuilt read-only on the top eligible candidates.

    Raises RuntimeError if every attempted candidate fails operationally so callers
    never overwrite a previous report with `[]`.
    """
    if top <= 0 or not candidates:
        return []
    workdir.mkdir(parents=True, exist_ok=True)
    g_run = git_runner or default_git_runner
    o_run = overbuilt_runner or default_overbuilt_runner
    gh_run = gh_runner or default_gh_issues

    eligible: list[CandidateRepo] = []
    for c in candidates:
        if c.ai_policy == "forbidden":
            continue
        if not _is_safe_repo(c.repo) or not _SHA40_RE.fullmatch(c.head_sha):
            continue
        eligible.append(c)
        if len(eligible) >= top:
            break

    results: list[dict[str, Any]] = []
    failures = 0
    last_err: Exception | None = None
    for c in eligible:
        try:
            results.append(
                _scan_one(
                    c,
                    workdir,
                    git_runner=g_run,
                    overbuilt_runner=o_run,
                    gh_runner=gh_run,
                )
            )
        except Exception as exc:
            failures += 1
            last_err = exc
            print(f"scan: skipped {c.repo} ({exc})", file=sys.stderr)
            continue

    if eligible and failures == len(eligible):
        raise RuntimeError(f"all {failures} scan(s) failed: {last_err}")
    return results
