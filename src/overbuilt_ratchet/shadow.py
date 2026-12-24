"""Stage 3: shadow-test.

Run a candidate overbuilt rule or false-positive fix read-only across the pinned corpus in
`evals/corpus.json` and diff the findings against the saved overbuilt baseline.

Planned contract (GEMINI_HANDOFF.md, MVP 3):
- Count true positives, false positives, and regressions per repo; measure runtime overhead.
- Keep a held-out split of corpus repos so proposals are not tuned only to the repos they
  came from.
- Promotion bar: `ShadowResult.passes_gate` (zero false positives, zero regressions, and
  at least one true positive), plus negligible runtime cost.
"""

from __future__ import annotations

from pathlib import Path

from overbuilt_ratchet.models import Proposal, ShadowResult


def shadow_test(proposal: Proposal, *, corpus: Path, baseline: Path | None = None) -> ShadowResult:
    """Evaluate one proposal against the pinned corpus. Not implemented yet."""
    raise NotImplementedError("shadow-test is not implemented yet (see GEMINI_HANDOFF.md)")
