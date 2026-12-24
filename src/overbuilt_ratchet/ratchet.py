"""Controlled-learning registry: capped, human-approved, hash-pinned.

Stage 4 of the pipeline. Borrowed from curie-eng/curie's controlled-learning model
(Apache-2.0, idea only): a learned rule becomes active only after a human approves it,
each scope holds at most 16 rules and 4096 bytes, and every run can pin the SHA-256 of
the active ruleset. The caps force pruning before anything new is added.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from pathlib import Path

from overbuilt_ratchet.models import RuleCard

MAX_RULES_PER_SCOPE = 16
MAX_BYTES_PER_SCOPE = 4096
REGISTRY_VERSION = 1


class RatchetError(Exception):
    """Base class for registry errors."""


class ApprovalRequired(RatchetError):
    """Raised when a promote or prune is attempted without explicit human approval."""


class CapExceeded(RatchetError):
    """Raised when a promotion would exceed the per-scope rule or byte cap."""


def _canonical(cards: Iterable[RuleCard]) -> bytes:
    rows = [c.to_dict() for c in sorted(cards, key=lambda c: (c.scope, c.id))]
    payload = {"version": REGISTRY_VERSION, "rules": rows}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


class Registry:
    """In-memory registry of active rule cards, grouped by scope."""

    def __init__(self, cards: Iterable[RuleCard] = ()) -> None:
        self._cards: dict[tuple[str, str], RuleCard] = {}
        for card in cards:
            key = (card.scope, card.id)
            if key in self._cards:
                raise RatchetError(f"duplicate rule {card.id!r} in scope {card.scope!r}")
            self._cards[key] = card
        for scope in self.scopes():
            self._check_caps(scope)

    # -- queries -----------------------------------------------------------
    def scopes(self) -> list[str]:
        return sorted({scope for scope, _ in self._cards})

    def active(self, scope: str | None = None) -> list[RuleCard]:
        cards = [c for c in self._cards.values() if scope is None or c.scope == scope]
        return sorted(cards, key=lambda c: (c.scope, c.id))

    def scope_bytes(self, scope: str) -> int:
        """UTF-8 size of the canonical JSON of the active rules in one scope."""
        return len(_canonical(self.active(scope)))

    def ruleset_hash(self, scope: str | None = None) -> str:
        """Deterministic SHA-256 of the active ruleset (all scopes, or one scope)."""
        return hashlib.sha256(_canonical(self.active(scope))).hexdigest()

    # -- mutations (human-approved only) -----------------------------------
    def promote(self, card: RuleCard, *, approved: bool) -> None:
        if not approved:
            raise ApprovalRequired(f"promoting {card.id!r} needs explicit human approval")
        key = (card.scope, card.id)
        if key in self._cards:
            msg = f"rule {card.id!r} already active in scope {card.scope!r}; prune first"
            raise RatchetError(msg)
        self._cards[key] = card
        try:
            self._check_caps(card.scope)
        except CapExceeded:
            del self._cards[key]
            raise

    def prune(self, scope: str, rule_id: str, *, approved: bool) -> RuleCard:
        if not approved:
            raise ApprovalRequired(f"pruning {rule_id!r} needs explicit human approval")
        try:
            return self._cards.pop((scope, rule_id))
        except KeyError:
            raise RatchetError(f"no active rule {rule_id!r} in scope {scope!r}") from None

    def _check_caps(self, scope: str) -> None:
        count = len(self.active(scope))
        if count > MAX_RULES_PER_SCOPE:
            raise CapExceeded(
                f"scope {scope!r} would hold {count} rules (cap {MAX_RULES_PER_SCOPE}); prune first"
            )
        size = self.scope_bytes(scope)
        if size > MAX_BYTES_PER_SCOPE:
            raise CapExceeded(
                f"scope {scope!r} would use {size} bytes (cap {MAX_BYTES_PER_SCOPE}); prune first"
            )

    # -- persistence -------------------------------------------------------
    @classmethod
    def load(cls, path: str | Path) -> Registry:
        p = Path(path)
        if not p.exists():
            return cls()
        data = json.loads(p.read_text(encoding="utf-8"))
        if data.get("version") != REGISTRY_VERSION:
            raise RatchetError(f"unsupported registry version {data.get('version')!r}")
        return cls(RuleCard(**row) for row in data.get("rules", []))

    def dumps(self) -> str:
        rows = [c.to_dict() for c in self.active()]
        data = {"version": REGISTRY_VERSION, "rules": rows}
        return json.dumps(data, indent=2, sort_keys=True) + "\n"

    def save(self, path: str | Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(self.dumps(), encoding="utf-8")


PRUNE_DISMISSAL_THRESHOLD = 3
PRUNE_STALE_DAYS = 90


def render_review_summary(
    registry: Registry,
    proposals: list[dict],
    shadow_results: list[dict] | None = None,
    *,
    rule_metrics: dict[str, dict] | None = None,
) -> tuple[str, dict]:
    """Build a compact Markdown + JSON review summary for human approval (never mutates)."""
    shadow_by_id = {
        str(r["proposal_id"]): r
        for r in (shadow_results or [])
        if isinstance(r, dict) and isinstance(r.get("proposal_id"), str)
    }
    promotable: list[dict] = []
    held: list[dict] = []
    for prop in proposals:
        if not isinstance(prop, dict) or not isinstance(prop.get("id"), str):
            continue
        pid = prop["id"]
        sr = shadow_by_id.get(pid)
        if sr is not None and sr.get("passes_gate") is True:
            promotable.append(
                {
                    "id": pid,
                    "kind": prop.get("kind"),
                    "source_repo": prop.get("source_repo"),
                    "shadow": sr,
                }
            )
        else:
            if sr is None:
                reason = "missing shadow-test"
            else:
                tp = sr.get("true_positives", 0)
                fp = sr.get("false_positives", 0)
                reg = sr.get("regressions", 0)
                reason = f"tp={tp} fp={fp} reg={reg}"
            held.append(
                {
                    "id": pid,
                    "kind": prop.get("kind"),
                    "source_repo": prop.get("source_repo"),
                    "reason": reason,
                }
            )

    prune_candidates: list[dict] = []
    metrics = rule_metrics or {}
    for card in registry.active():
        m = metrics.get(f"{card.scope}:{card.id}") or metrics.get(card.id) or {}
        if not isinstance(m, dict):
            continue
        dismissals = m.get("dismissals", 0)
        stale_days = m.get("last_hit_days", 0)
        reasons: list[str] = []
        if (
            isinstance(dismissals, int)
            and not isinstance(dismissals, bool)
            and dismissals >= PRUNE_DISMISSAL_THRESHOLD
        ):
            reasons.append(f"{dismissals} dismissals")
        if (
            isinstance(stale_days, int)
            and not isinstance(stale_days, bool)
            and stale_days >= PRUNE_STALE_DAYS
        ):
            reasons.append(f"no hits in {stale_days}d")
        if reasons:
            prune_candidates.append({"scope": card.scope, "id": card.id, "reasons": reasons})

    summary_json = {
        "ruleset_sha256": registry.ruleset_hash(),
        "active_rules": len(registry.active()),
        "promotable": promotable,
        "held": held,
        "prune_candidates": prune_candidates,
    }

    lines = [
        "# overbuilt-ratchet Review Summary",
        "",
        f"- **Active rules:** {summary_json['active_rules']}",
        f"- **Ruleset SHA-256:** `{summary_json['ruleset_sha256']}`",
        "",
        f"## Promotable ({len(promotable)})",
    ]
    if promotable:
        for item in promotable:
            lines.append(
                f"- `{item['id']}` ({item['kind']} from `{item['source_repo']}`) — gate PASS"
            )
    else:
        lines.append("- None")

    lines.extend(["", f"## Held ({len(held)})"])
    if held:
        for item in held:
            lines.append(
                f"- `{item['id']}` ({item['kind']} from `{item['source_repo']}`) — {item['reason']}"
            )
    else:
        lines.append("- None")

    lines.extend(["", f"## Pruning Candidates ({len(prune_candidates)})"])
    if prune_candidates:
        for item in prune_candidates:
            lines.append(f"- `{item['scope']}:{item['id']}` — {', '.join(item['reasons'])}")
    else:
        lines.append("- None")

    return "\n".join(lines) + "\n", summary_json


def compute_diff_sha256(diff_text: str | bytes) -> str:
    """Return lowercase 64-char SHA-256 hex digest of a review diff."""
    if isinstance(diff_text, str):
        try:
            raw = diff_text.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise RatchetError("diff_text is not valid UTF-8") from exc
    elif isinstance(diff_text, (bytes, bytearray)):
        raw = bytes(diff_text)
        try:
            raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise RatchetError("diff_text is not valid UTF-8") from exc
    else:
        raise RatchetError("diff_text must be str or bytes")
    return hashlib.sha256(raw).hexdigest()


def _is_sha256_hex(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def bind_verdict_to_diff(
    verdict: str,
    diff_text: str | bytes,
    *,
    reviewer: str,
    ruleset_sha256: str | None = None,
) -> dict[str, str]:
    """Bind a review verdict to the exact SHA-256 of the reviewed diff."""
    if not isinstance(verdict, str) or not verdict.strip():
        raise RatchetError("verdict must be a non-empty string")
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise RatchetError("reviewer must be a non-empty string")
    record = {
        "verdict": verdict.strip().upper(),
        "reviewer": reviewer.strip(),
        "diff_sha256": compute_diff_sha256(diff_text),
    }
    if ruleset_sha256 is not None:
        if not _is_sha256_hex(ruleset_sha256):
            raise RatchetError("ruleset_sha256 must be a lowercase 64-char hex digest")
        record["ruleset_sha256"] = ruleset_sha256
    return record


def verify_verdict_binding(
    record: dict,
    diff_text: str | bytes,
    *,
    expected_ruleset_sha256: str | None = None,
) -> tuple[bool, str]:
    """Fail-closed check that a stored verdict record is bound to the current diff.

    Returns ``(True, "ok")`` when the record carries non-empty ``verdict`` and
    ``reviewer`` strings and its ``diff_sha256`` (and optional
    ``ruleset_sha256``) matches. ``True`` indicates integrity binding only,
    not approval (a ``FINDINGS`` record also binds validly).
    """
    if not isinstance(record, dict):
        return False, "invalid verdict record"
    verdict = record.get("verdict")
    if not isinstance(verdict, str) or not verdict.strip():
        return False, "missing or empty verdict"
    reviewer = record.get("reviewer")
    if not isinstance(reviewer, str) or not reviewer.strip():
        return False, "missing or empty reviewer"
    stored_diff = record.get("diff_sha256")
    if not _is_sha256_hex(stored_diff):
        return False, "missing or malformed diff_sha256"
    try:
        actual_diff = compute_diff_sha256(diff_text)
    except RatchetError as exc:
        return False, str(exc)
    if stored_diff != actual_diff:
        return False, f"diff_sha256 mismatch (stored {stored_diff[:12]}, actual {actual_diff[:12]})"
    has_rules = "ruleset_sha256" in record
    stored_rules = record.get("ruleset_sha256")
    if has_rules and not _is_sha256_hex(stored_rules):
        return False, "missing or malformed ruleset_sha256"
    if expected_ruleset_sha256 is not None:
        if not has_rules:
            return False, "missing or malformed ruleset_sha256"
        if stored_rules != expected_ruleset_sha256:
            return False, "ruleset_sha256 mismatch"
    return True, "ok"
