"""Stage 2a: scan.

Shallow-clone shortlisted repos at their pinned head SHA into an isolated temp dir and run
`overbuilt audit --json` read-only (graft an empty-tree base when a full-repo audit is
needed). Never execute code, install hooks, or run package scripts from a scanned repo.

Planned contract (GEMINI_HANDOFF.md, MVP 2):
- Verify every finding against the actual file lines.
- Dedupe against the repo's existing open and closed issues before anything is drafted.
- Record the repo's positive posture (e.g. SHA-pinned Actions, digest-pinned images) so
  drafts can cite what the repo already gets right.
- Output: verified findings plus posture JSON per repo.
"""

from __future__ import annotations

from pathlib import Path

from overbuilt_ratchet.models import CandidateRepo


def scan(candidates: list[CandidateRepo], *, workdir: Path, top: int = 10) -> list[dict]:
    """Run overbuilt read-only on the top candidates. Not implemented yet."""
    raise NotImplementedError("scan is not implemented yet (see GEMINI_HANDOFF.md)")
