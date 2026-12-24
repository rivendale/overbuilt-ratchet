"""Typed records shared across the pipeline stages (stdlib dataclasses only)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

ProposalKind = Literal["overbuilt_fp_fix", "overbuilt_new_rule", "repo_issue_draft"]
PROPOSAL_KINDS: tuple[str, ...] = ("overbuilt_fp_fix", "overbuilt_new_rule", "repo_issue_draft")


@dataclass(frozen=True)
class CandidateRepo:
    """A public repo found by `scout`, ranked by maintainer responsiveness."""

    repo: str  # "owner/name"
    default_branch: str
    head_sha: str  # full 40-char commit SHA the scan is pinned to
    stars: int
    license: str | None = None
    issues_closed_30d: int = 0
    median_close_hours: float | None = None
    ai_policy: Literal["allowed", "unknown", "forbidden"] = "unknown"
    score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Proposal:
    """A proposal-only output. Proposals are drafts; nothing is posted or merged by this tool."""

    id: str
    kind: ProposalKind
    source_repo: str
    summary: str
    evidence: tuple[str, ...] = ()  # "path:line" references
    source_license: str | None = None
    proposed_check: str | None = None
    do_not_apply_when: str | None = None
    expected_fp_risk: Literal["low", "medium", "high"] | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["evidence"] = list(self.evidence)
        return data


@dataclass(frozen=True)
class ShadowResult:
    """Outcome of running one proposal read-only across the pinned corpus."""

    proposal_id: str
    corpus_sha256: str
    repos_tested: int
    true_positives: int = 0
    false_positives: int = 0
    regressions: int = 0
    max_overhead_ms: float = 0.0
    per_repo: dict[str, dict[str, int]] = field(default_factory=dict)

    @property
    def passes_gate(self) -> bool:
        """Zero false positives, zero regressions, and at least one true positive on real repos."""
        return self.false_positives == 0 and self.regressions == 0 and self.true_positives > 0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["passes_gate"] = self.passes_gate
        return data


@dataclass(frozen=True)
class RuleCard:
    """A promoted, human-approved learned rule or pattern card held in the ratchet registry."""

    id: str
    scope: str
    text: str
    adr: str  # one line saying why this was promoted
    approved_by: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
