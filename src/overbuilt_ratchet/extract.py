"""Stage 2b: extract.

Turn verified scan results into deterministic, schema-validated proposal drafts
conforming to `schemas/proposal.schema.json`. Zero LLM calls, draft-only.

Hard rules:
- AGPL / unknown / NOASSERTION licenses are skipped for external `repo_issue_draft` items.
- Secret-kind findings are never included in external issue drafts.
- Only `verification == "content_matched"` findings with integer lines >= 1 are drafted.
- Only repos with `issue_dedupe_status == "ok"` emit `repo_issue_draft` items.
- Proposal IDs hash full evidence and check content so stale shadow results cannot be reused.
- Every issue draft cites sanitized `file:line` references, credits positive posture, notes it is
  AI-assisted, ends with "Spotted with overbuilt", and makes no unsolicited PR offer.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from overbuilt_ratchet.models import PROPOSAL_KINDS

_SAFE_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_EVIDENCE_RE = re.compile(r"^[^\x00-\x1f\x7f]+:[0-9]+$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_SECRET_KIND_RE = re.compile(r"(secret|token|key|credential|password|private|auth)", re.IGNORECASE)
_BLOCKED_LICENSE_RE = re.compile(r"(?:agpl|affero|noassertion|other)", re.IGNORECASE)
_ALLOWED_PROPOSAL_KEYS = frozenset(
    {
        "id",
        "kind",
        "source_repo",
        "source_sha",
        "source_license",
        "summary",
        "evidence",
        "proposed_check",
        "do_not_apply_when",
        "expected_fp_risk",
        "title",
        "body",
        "status",
    }
)


def _is_draftable_license(license_id: str | None) -> bool:
    """Fail closed: require a non-empty license string that is not AGPL/Affero/unknown."""
    if not license_id or not license_id.strip():
        return False
    if license_id.strip().lower() in {"unknown", "none"}:
        return False
    return _BLOCKED_LICENSE_RE.search(license_id) is None


def _short_id(prefix: str, repo: str, sha: str | None, *content_parts: str) -> str:
    payload = json.dumps([prefix, repo, sha or "", *content_parts], separators=(",", ":")).encode()
    return f"{prefix}-{hashlib.sha256(payload).hexdigest()[:12]}"


def _safe_inline_code(text: str, limit: int = 240) -> str:
    """Strip control chars/newlines, neutralize mentions and backticks for safe Markdown."""
    cleaned = _CTRL_RE.sub(" ", text).strip()
    cleaned = cleaned.replace("`", "'").replace("@", "(at)")
    return cleaned[:limit]


def _posture_highlights(posture: Any) -> list[str]:
    if not isinstance(posture, dict):
        return []
    notes: list[str] = []
    sha_pin = posture.get("sha_pinned_actions", 0)
    if isinstance(sha_pin, int) and sha_pin > 0:
        notes.append(f"{sha_pin} SHA-pinned GitHub Action(s)")
    wf_perms = posture.get("workflows_with_permissions", 0)
    wf_total = posture.get("workflows_total", 0)
    if isinstance(wf_perms, int) and isinstance(wf_total, int) and wf_perms > 0:
        notes.append(f"explicit `permissions:` in {wf_perms}/{wf_total} workflow(s)")
    jt = posture.get("jobs_with_timeout", 0)
    j_tot = posture.get("jobs_total", 0)
    if isinstance(jt, int) and isinstance(j_tot, int) and jt > 0:
        notes.append(f"`timeout-minutes` on {jt}/{j_tot} job(s)")
    dp = posture.get("digest_pinned_docker_froms", 0)
    if isinstance(dp, int) and dp > 0:
        notes.append(f"{dp} digest-pinned Docker `FROM` image(s)")
    return notes


def validate_proposal(prop: Any) -> None:
    """Validate one proposal dict against the `schemas/proposal.schema.json` contract."""
    if not isinstance(prop, dict):
        raise ValueError("proposal must be a dict")
    extra = set(prop.keys()) - _ALLOWED_PROPOSAL_KEYS
    if extra:
        raise ValueError(f"proposal has unexpected key(s): {sorted(extra)}")
    for req in ("id", "kind", "source_repo", "summary"):
        val = prop.get(req)
        if not isinstance(val, str) or not val:
            raise ValueError(f"proposal missing non-empty {req!r}")
    kind = prop["kind"]
    if kind not in PROPOSAL_KINDS:
        raise ValueError(f"invalid proposal kind {kind!r}")
    if not _SAFE_REPO_RE.fullmatch(prop["source_repo"]):
        raise ValueError(f"invalid source_repo {prop['source_repo']!r}")
    if "source_sha" in prop and (
        not isinstance(prop["source_sha"], str) or not _SHA40_RE.fullmatch(prop["source_sha"])
    ):
        raise ValueError("source_sha must be a 40-char lowercase hex SHA")
    if "source_license" in prop and prop["source_license"] is not None:
        if not isinstance(prop["source_license"], str):
            raise ValueError("source_license must be a string or null")
    if "evidence" in prop:
        ev = prop["evidence"]
        if not isinstance(ev, list) or not all(
            isinstance(x, str) and _EVIDENCE_RE.fullmatch(x) for x in ev
        ):
            raise ValueError("evidence must be a list of 'path:line' strings")
    if "expected_fp_risk" in prop and prop["expected_fp_risk"] not in (
        "low",
        "medium",
        "high",
        None,
    ):
        raise ValueError("invalid expected_fp_risk")

    if kind == "overbuilt_fp_fix":
        ev = prop.get("evidence")
        if not isinstance(ev, list) or not ev:
            raise ValueError("overbuilt_fp_fix requires non-empty evidence")
        if not isinstance(prop.get("proposed_check"), str) or not prop["proposed_check"]:
            raise ValueError("overbuilt_fp_fix requires proposed_check")
    elif kind == "overbuilt_new_rule":
        if not isinstance(prop.get("proposed_check"), str) or not prop["proposed_check"]:
            raise ValueError("overbuilt_new_rule requires proposed_check")
        if not isinstance(prop.get("do_not_apply_when"), str) or not prop["do_not_apply_when"]:
            raise ValueError("overbuilt_new_rule requires do_not_apply_when")
    elif kind == "repo_issue_draft":
        ev = prop.get("evidence")
        if not isinstance(ev, list) or not ev:
            raise ValueError("repo_issue_draft requires non-empty evidence")
        if prop.get("status") != "draft":
            raise ValueError("repo_issue_draft status must be 'draft'")
        for req in ("title", "body"):
            if not isinstance(prop.get(req), str) or not prop[req]:
                raise ValueError(f"repo_issue_draft requires non-empty {req!r}")


def _build_issue_draft(entry: dict[str, Any]) -> dict[str, Any] | None:
    repo = entry.get("repo")
    if not isinstance(repo, str) or not _SAFE_REPO_RE.fullmatch(repo):
        return None
    lic = entry.get("license") if isinstance(entry.get("license"), str) else None
    if not _is_draftable_license(lic):
        return None
    if entry.get("issue_dedupe_status") != "ok":
        return None

    findings = entry.get("verified_findings")
    if not isinstance(findings, list):
        return None

    eligible: list[dict[str, Any]] = []
    evidence: list[str] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        if f.get("verification") != "content_matched":
            continue
        kind = f.get("kind")
        rel_file = f.get("file")
        line = f.get("line")
        detail = f.get("detail")
        if (
            not isinstance(kind, str)
            or _SECRET_KIND_RE.search(kind)
            or not isinstance(rel_file, str)
            or not rel_file
            or _CTRL_RE.search(rel_file)
            or isinstance(line, bool)
            or not isinstance(line, int)
            or line < 1
            or not isinstance(detail, str)
        ):
            continue
        ref = f"{rel_file}:{line}"
        if not _EVIDENCE_RE.fullmatch(ref):
            continue
        eligible.append(f)
        evidence.append(ref)

    if not eligible:
        return None

    sha = entry.get("head_sha")
    sha_ok = isinstance(sha, str) and _SHA40_RE.fullmatch(sha) is not None
    sha_note = f" at `{sha[:12]}`" if sha_ok else ""
    highlights = _posture_highlights(entry.get("posture"))

    lines = [
        f"Hi — sharing a small, AI-assisted hygiene note from a read-only check{sha_note}:",
        "",
    ]
    if highlights:
        lines.append("Nice to see you already have " + ", ".join(highlights) + ".")
        lines.append("")
    lines.append("A few pinned items stood out:")
    for f in eligible[:10]:
        line_suffix = f":{f['line']}"
        path_limit = max(1, 160 - len(line_suffix))
        safe_path = _safe_inline_code(f["file"], limit=path_limit)
        safe_loc = f"{safe_path}{line_suffix}"
        safe_kind = _safe_inline_code(f["kind"], limit=80)
        safe_detail = _safe_inline_code(f["detail"], limit=220)
        lines.append(f"- `{safe_loc}` (`{safe_kind}`): `{safe_detail}`")
    remaining = len(eligible) - 10
    if remaining > 0:
        lines.append(f"- ... and {remaining} more item{'s' if remaining != 1 else ''}.")
    lines.append("")
    lines.append("Sharing as a note only in case it is useful. Spotted with overbuilt.")

    count = len(eligible)
    title = f"Small CI/hygiene note ({count} pinned item{'s' if count != 1 else ''})"
    summary = f"{count} content-verified hygiene finding(s) on {repo}"
    body = "\n".join(lines)
    ev_slice = evidence[:10]
    prop: dict[str, Any] = {
        "id": _short_id("draft", repo, sha if sha_ok else None, summary, title, body, *ev_slice),
        "kind": "repo_issue_draft",
        "source_repo": repo,
        "source_license": lic,
        "summary": summary,
        "evidence": ev_slice,
        "expected_fp_risk": "low",
        "title": title,
        "body": body,
        "status": "draft",
    }
    if sha_ok:
        prop["source_sha"] = sha
    validate_proposal(prop)
    return prop


def _build_fp_proposals(entry: dict[str, Any]) -> list[dict[str, Any]]:
    repo = entry.get("repo")
    if not isinstance(repo, str) or not _SAFE_REPO_RE.fullmatch(repo):
        return []
    lic = entry.get("license") if isinstance(entry.get("license"), str) else None
    sha = entry.get("head_sha")
    sha_ok = isinstance(sha, str) and _SHA40_RE.fullmatch(sha) is not None
    raw_fps = entry.get("fp_candidates")
    if not isinstance(raw_fps, list):
        return []

    out: list[dict[str, Any]] = []
    for fp in raw_fps:
        if not isinstance(fp, dict):
            continue
        rel_file = fp.get("file")
        line = fp.get("line")
        check = fp.get("proposed_check")
        summary = fp.get("summary")
        if (
            not isinstance(rel_file, str)
            or not rel_file
            or _CTRL_RE.search(rel_file)
            or isinstance(line, bool)
            or not isinstance(line, int)
            or line < 1
            or not isinstance(check, str)
            or not check
            or not isinstance(summary, str)
            or not summary
        ):
            continue
        ref = f"{rel_file}:{line}"
        if not _EVIDENCE_RE.fullmatch(ref):
            continue
        prop: dict[str, Any] = {
            "id": _short_id("fp", repo, sha if sha_ok else None, ref, check, summary),
            "kind": "overbuilt_fp_fix",
            "source_repo": repo,
            "source_license": lic,
            "summary": summary,
            "evidence": [ref],
            "proposed_check": check,
            "expected_fp_risk": "low",
        }
        if sha_ok:
            prop["source_sha"] = sha
        validate_proposal(prop)
        out.append(prop)
    return out


def extract(scan_results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deterministically produce schema-validated proposal drafts from scan output."""
    if not isinstance(scan_results, list):
        raise ValueError("scan_results must be a JSON array")
    proposals: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for entry in scan_results:
        if not isinstance(entry, dict):
            continue
        draft = _build_issue_draft(entry)
        if draft is not None and draft["id"] not in seen_ids:
            seen_ids.add(draft["id"])
            proposals.append(draft)
        for fp in _build_fp_proposals(entry):
            if fp["id"] not in seen_ids:
                seen_ids.add(fp["id"])
                proposals.append(fp)
    return proposals
