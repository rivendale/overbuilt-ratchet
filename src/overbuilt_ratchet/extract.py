"""Stage 2b: extract.

Turn verified overbuilt findings, repo configs, and recent fix commits into structured
proposals that validate against `schemas/proposal.schema.json`.

Planned contract (GEMINI_HANDOFF.md; deferred until scout, scan, and shadow-test are solid):
- Deterministic extraction first. An optional LLM pass is proposal-only: read-only, with
  no tools that write, post, or persist anything.
- Exactly three proposal kinds: `overbuilt_fp_fix`, `overbuilt_new_rule`, `repo_issue_draft`.
- Issue drafts cite exact lines and the repo's own posture, say they were spotted with
  overbuilt, and never offer an unsolicited PR.
- Output: `proposals.json`.
"""

from __future__ import annotations

from overbuilt_ratchet.models import Proposal


def extract(scan_results: list[dict]) -> list[Proposal]:
    """Produce structured proposals from scan output. Not implemented yet."""
    raise NotImplementedError("extract is not implemented yet (see GEMINI_HANDOFF.md)")
