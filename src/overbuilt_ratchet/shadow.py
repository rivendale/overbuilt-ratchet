"""Stage 3: shadow-test.

Run a candidate overbuilt rule or false-positive fix read-only across the pinned corpus in
`evals/corpus.json` and diff findings against the baseline.

Never copies code from AGPL-3.0 corpus entries (ideas/signals only).
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from overbuilt_ratchet import runner
from overbuilt_ratchet.models import PROPOSAL_KINDS, Proposal, ProposalKind, ShadowResult

_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_SAFE_PART_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_VALID_SPLITS = frozenset({"train", "heldout"})
_EVIDENCE_RE = re.compile(r"^(.+):(\d+)$")

CandidateEvalRunner = Callable[[Proposal, Path, str, dict[str, Any]], dict[str, Any]]


def _is_safe_repo(full_name: str) -> bool:
    parts = full_name.split("/")
    if len(parts) != 2:
        return False
    return all(
        part not in ("", ".", "..") and _SAFE_PART_RE.fullmatch(part) is not None
        for part in parts
    )


def _canonical_sha256(data: Any) -> str:
    raw = json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _parse_evidence(evidence: tuple[str, ...]) -> set[tuple[str, int]]:
    locs: set[tuple[str, int]] = set()
    for ref in evidence:
        m = _EVIDENCE_RE.fullmatch(ref.strip())
        if m:
            locs.add((m.group(1).replace("\\", "/"), int(m.group(2))))
    return locs


def load_corpus(path: Path) -> tuple[str, list[dict[str, Any]]]:
    """Validate evals/corpus.json and return (canonical_sha256, entries)."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("repos"), list):
        raise ValueError(f"{path}: expected object with 'repos' array")
    entries: list[dict[str, Any]] = []
    for idx, item in enumerate(raw["repos"]):
        if not isinstance(item, dict):
            raise ValueError(f"{path}: repos[{idx}] must be an object")
        repo = item.get("repo")
        sha = item.get("sha")
        split = item.get("split")
        if not isinstance(repo, str) or not _is_safe_repo(repo):
            raise ValueError(f"{path}: repos[{idx}] invalid repo {repo!r}")
        if not isinstance(sha, str) or not _SHA40_RE.fullmatch(sha):
            raise ValueError(f"{path}: repos[{idx}] invalid 40-char sha {sha!r}")
        if split not in _VALID_SPLITS:
            raise ValueError(f"{path}: repos[{idx}] invalid split {split!r}")
        entries.append(
            {
                "repo": repo,
                "ref": str(item.get("ref") or "main"),
                "sha": sha,
                "license": item.get("license") if isinstance(item.get("license"), str) else None,
                "role": str(item.get("role") or "reference"),
                "split": split,
            }
        )
    if not entries:
        raise ValueError(f"{path}: corpus contains no repos")
    return _canonical_sha256(entries), entries


def load_proposals(path: Path) -> list[Proposal]:
    """Load proposals JSON array into typed Proposal records (invalid kinds rejected)."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError(f"{path}: expected a JSON array of proposals")
    out: list[Proposal] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"{path}: proposals[{idx}] must be an object")
        pid = item.get("id")
        kind = item.get("kind")
        src = item.get("source_repo")
        summary = item.get("summary")
        if (
            not isinstance(pid, str)
            or not pid
            or not isinstance(src, str)
            or not _is_safe_repo(src)
            or not isinstance(summary, str)
            or not summary
            or kind not in PROPOSAL_KINDS
        ):
            raise ValueError(f"{path}: proposals[{idx}] missing or invalid required fields")
        typed_kind: ProposalKind = kind
        raw_ev = item.get("evidence", [])
        evidence = (
            tuple(str(e) for e in raw_ev if isinstance(e, str))
            if isinstance(raw_ev, list)
            else ()
        )
        risk = item.get("expected_fp_risk")
        if risk not in ("low", "medium", "high", None):
            risk = None
        out.append(
            Proposal(
                id=pid,
                kind=typed_kind,
                source_repo=src,
                summary=summary,
                evidence=evidence,
                source_license=item.get("source_license")
                if isinstance(item.get("source_license"), str)
                else None,
                proposed_check=item.get("proposed_check")
                if isinstance(item.get("proposed_check"), str)
                else None,
                do_not_apply_when=item.get("do_not_apply_when")
                if isinstance(item.get("do_not_apply_when"), str)
                else None,
                expected_fp_risk=risk,
            )
        )
    return out


def make_bin_candidate_runner(candidate_bin: str) -> CandidateEvalRunner:
    """Build a read-only candidate runner backed by a resolved absolute executable path."""
    import os

    if os.sep in candidate_bin or (os.altsep and os.altsep in candidate_bin):
        resolved = Path(candidate_bin).resolve()
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise ValueError(f"candidate binary is not an executable file: {candidate_bin!r}")
        bin_path = str(resolved)
    else:
        found = shutil.which(candidate_bin)
        if not found:
            raise ValueError(f"candidate binary not found on PATH: {candidate_bin!r}")
        bin_path = str(Path(found).resolve())

    def _run(
        proposal: Proposal, clone_dir: Path, base_commit: str, entry: dict[str, Any]
    ) -> dict[str, Any]:
        proc = subprocess.run(
            [bin_path, "audit", "--json", "--base", base_commit],
            cwd=str(clone_dir),
            env=runner._sanitized_git_env(),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode not in (0, 1):
            detail = runner._clean_excerpt(proc.stderr or proc.stdout or "", limit=200)
            raise RuntimeError(f"candidate audit failed ({proc.returncode}): {detail}")
        if not proc.stdout.strip():
            raise RuntimeError("candidate audit returned empty output")
        parsed = json.loads(proc.stdout)
        if not isinstance(parsed, dict) or not isinstance(parsed.get("findings"), list):
            raise RuntimeError("candidate audit returned malformed JSON schema")
        return parsed

    return _run


def _finding_key(item: Any) -> tuple[str, str, int | None]:
    if not isinstance(item, dict):
        raise ValueError("malformed finding entry: expected object")
    kind = item.get("kind")
    f = item.get("file")
    line = item.get("line")
    if not isinstance(kind, str) or not kind or not isinstance(f, str) or not f:
        raise ValueError("malformed finding entry: missing kind or file")
    if line is not None and (isinstance(line, bool) or not isinstance(line, int) or line < 1):
        raise ValueError(f"malformed finding entry: invalid line {line!r}")
    return (kind, f.replace("\\", "/"), line)


def _extract_keys(payload: Any) -> set[tuple[str, str, int | None]]:
    if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
        raise ValueError("audit payload must be a dict with a 'findings' list")
    return {_finding_key(item) for item in payload["findings"]}


def _load_findings_map(path: Path | None) -> dict[str, dict[str, Any]]:
    """Load saved findings keyed by repo name, keeping head_sha for mismatch validation."""
    if path is None:
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        out: dict[str, dict[str, Any]] = {}
        for entry in raw:
            if not isinstance(entry, dict) or not isinstance(entry.get("repo"), str):
                raise ValueError(f"{path}: malformed scan entry")
            if entry.get("unverified_count", 0) != 0:
                raise ValueError(
                    f"{path}: {entry['repo']} has unverified findings; use full raw baseline"
                )
            combined = list(entry.get("verified_findings", [])) + list(
                entry.get("deduped_findings", [])
            )
            out[entry["repo"]] = {
                "sha": entry.get("head_sha"),
                "findings": combined,
            }
        return out
    if isinstance(raw, dict):
        out = {}
        for k, v in raw.items():
            if not isinstance(v, dict) or not isinstance(v.get("findings"), list):
                raise ValueError(f"{path}: entry {k!r} missing 'findings' list")
            out[str(k)] = {"sha": v.get("sha") or v.get("head_sha"), "findings": v["findings"]}
        return out
    raise ValueError(f"{path}: unsupported findings JSON shape")


def _checkout_pinned(
    entry: dict[str, Any], workdir: Path, git_runner: runner.GitRunner
) -> tuple[Path, str]:
    clone_dir = Path(tempfile.mkdtemp(prefix="ratchet-shadow-", dir=str(workdir)))
    try:
        origin_url = f"https://github.com/{entry['repo']}.git"
        for cmd in (
            ["init", "-q"],
            ["remote", "add", "origin", origin_url],
            ["fetch", "--depth", "1", "origin", entry["sha"]],
            ["checkout", "--detach", "-q", "FETCH_HEAD"],
        ):
            proc = git_runner(cmd, clone_dir)
            if proc.returncode != 0:
                detail = runner._clean_excerpt(proc.stderr or proc.stdout or "", limit=160)
                raise RuntimeError(f"git {' '.join(cmd[:2])} failed: {detail}")
        ct = git_runner(["commit-tree", runner.EMPTY_TREE_SHA, "-m", "empty"], clone_dir)
        empty_commit = ct.stdout.strip()
        if ct.returncode != 0 or not _SHA40_RE.fullmatch(empty_commit):
            raise RuntimeError("git commit-tree failed for empty base")
        syn = git_runner(
            ["commit-tree", "HEAD^{tree}", "-p", empty_commit, "-m", "shadow"], clone_dir
        )
        syn_commit = syn.stdout.strip()
        if syn.returncode != 0 or not _SHA40_RE.fullmatch(syn_commit):
            raise RuntimeError("git commit-tree failed for synthetic shadow commit")
        co = git_runner(["checkout", "--detach", "-q", syn_commit], clone_dir)
        if co.returncode != 0:
            raise RuntimeError("git checkout failed for synthetic shadow commit")
        mb = git_runner(["merge-base", empty_commit, "HEAD"], clone_dir)
        if mb.returncode != 0 or mb.stdout.strip() != empty_commit:
            raise RuntimeError("merge-base verification against empty commit failed")
        return clone_dir, empty_commit
    except Exception:
        try:
            shutil.rmtree(clone_dir)
        except OSError as exc:
            print(f"shadow-test: failed to remove temp dir {clone_dir} ({exc})", file=sys.stderr)
        raise


def _classify_diff(
    proposal: Proposal,
    base_keys: set[tuple[str, str, int | None]],
    cand_keys: set[tuple[str, str, int | None]],
    repo_name: str,
) -> tuple[int, int, int]:
    """Classify (true_positives, false_positives, regressions) using exact file:line evidence."""
    added = cand_keys - base_keys
    removed = base_keys - cand_keys
    evidence_locs = _parse_evidence(proposal.evidence)

    if proposal.kind == "overbuilt_fp_fix":
        tp = 0
        reg = 0
        matched_locs: set[tuple[str, int]] = set()
        for key in sorted(removed):
            loc = (key[1], key[2])
            if (
                repo_name == proposal.source_repo
                and evidence_locs
                and loc in evidence_locs
            ):
                # Fail closed if >1 distinct finding kind was removed at the same evidence line.
                if loc in matched_locs:
                    reg += 1
                else:
                    matched_locs.add(loc)
                    tp += 1
            else:
                reg += 1
        fp = len(added)
        return tp, fp, reg

    # overbuilt_new_rule (and dry evaluation of issue drafts):
    regressions = len(removed)
    tp = 0
    fp = 0
    matched_locs = set()
    for key in sorted(added):
        loc = (key[1], key[2])
        if repo_name == proposal.source_repo and evidence_locs and loc in evidence_locs:
            # Fail closed if >1 distinct finding kind was added at the same evidence line.
            if loc in matched_locs:
                fp += 1
            else:
                matched_locs.add(loc)
                tp += 1
        else:
            fp += 1
    return tp, fp, regressions


def shadow_test(
    proposal: Proposal,
    *,
    corpus: Path,
    baseline: Path | None = None,
    candidate_findings: Path | None = None,
    workdir: Path | None = None,
    git_runner: runner.GitRunner | None = None,
    overbuilt_runner: runner.OverbuiltRunner | None = None,
    candidate_runner: CandidateEvalRunner | None = None,
) -> ShadowResult:
    """Evaluate one proposal read-only across EVERY pinned corpus repository.

    Requires an actual candidate evaluator (`candidate_runner` or `candidate_findings`).
    Fails closed (raises RuntimeError) if any corpus repo fails operationally.
    """
    if candidate_runner is None and candidate_findings is None:
        raise ValueError(
            "shadow-test requires a candidate evaluator (candidate_runner or --candidate-findings)"
        )
    corpus_sha, entries = load_corpus(corpus)
    baseline_map = _load_findings_map(baseline)
    cand_map = _load_findings_map(candidate_findings)
    g_run = git_runner or runner.default_git_runner
    o_run = overbuilt_runner or runner.default_overbuilt_runner
    wd = workdir or Path(tempfile.gettempdir())
    wd.mkdir(parents=True, exist_ok=True)

    total_tp = 0
    total_fp = 0
    total_reg = 0
    max_overhead_ms = 0.0
    per_repo: dict[str, dict[str, Any]] = {}

    for entry in entries:
        repo_name = entry["repo"]
        repo_sha = entry["sha"]
        clone_dir: Path | None = None
        try:
            saved_base = baseline_map.get(repo_name)
            if saved_base is not None:
                if saved_base.get("sha") != repo_sha:
                    raise ValueError(
                        f"baseline SHA mismatch or missing for {repo_name}: "
                        f"{saved_base.get('sha')} != {repo_sha}"
                    )
            saved_cand = cand_map.get(repo_name) if candidate_runner is None else None
            if saved_cand is not None:
                if saved_cand.get("sha") != repo_sha:
                    raise ValueError(
                        f"candidate SHA mismatch or missing for {repo_name}: "
                        f"{saved_cand.get('sha')} != {repo_sha}"
                    )

            need_clone = saved_base is None or candidate_runner is not None
            empty_commit = ""
            if need_clone:
                clone_dir, empty_commit = _checkout_pinned(entry, wd, g_run)

            base_ms: float | None = None
            if saved_base is not None:
                base_payload = saved_base
            else:
                assert clone_dir is not None
                t0 = time.perf_counter()
                base_payload = o_run(clone_dir, empty_commit)
                base_ms = (time.perf_counter() - t0) * 1000.0

            cand_ms: float | None = None
            if candidate_runner is not None:
                assert clone_dir is not None
                t1 = time.perf_counter()
                cand_payload = candidate_runner(proposal, clone_dir, empty_commit, entry)
                cand_ms = (time.perf_counter() - t1) * 1000.0
            else:
                if saved_cand is None:
                    raise ValueError(f"missing candidate findings for {repo_name}")
                cand_payload = saved_cand

            overhead_ms = (
                max(0.0, round(cand_ms - base_ms, 2))
                if base_ms is not None and cand_ms is not None
                else 0.0
            )
            base_keys = _extract_keys(base_payload)
            cand_keys = _extract_keys(cand_payload)
            tp, fp, reg = _classify_diff(proposal, base_keys, cand_keys, repo_name)
            total_tp += tp
            total_fp += fp
            total_reg += reg
            if overhead_ms > max_overhead_ms:
                max_overhead_ms = overhead_ms
            per_repo[repo_name] = {
                "split": entry["split"],
                "baseline_count": len(base_keys),
                "candidate_count": len(cand_keys),
                "true_positives": tp,
                "false_positives": fp,
                "regressions": reg,
                "overhead_ms": overhead_ms,
            }
        except Exception as exc:
            safe_msg = runner._clean_excerpt(str(exc), limit=200)
            raise RuntimeError(f"shadow-test failed on {repo_name}: {safe_msg}") from exc
        finally:
            if clone_dir is not None:
                try:
                    shutil.rmtree(clone_dir)
                except OSError as exc:
                    print(
                        f"shadow-test: failed to remove temp dir {clone_dir} ({exc})",
                        file=sys.stderr,
                    )

    return ShadowResult(
        proposal_id=proposal.id,
        corpus_sha256=corpus_sha,
        repos_tested=len(per_repo),
        true_positives=total_tp,
        false_positives=total_fp,
        regressions=total_reg,
        max_overhead_ms=round(max_overhead_ms, 2),
        per_repo=per_repo,
    )
