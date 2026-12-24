import hashlib
import json

import pytest

from overbuilt_ratchet import __version__
from overbuilt_ratchet.cli import main
from overbuilt_ratchet.models import RuleCard
from overbuilt_ratchet.ratchet import (
    MAX_BYTES_PER_SCOPE,
    MAX_RULES_PER_SCOPE,
    ApprovalRequired,
    CapExceeded,
    RatchetError,
    Registry,
    bind_verdict_to_diff,
    compute_diff_sha256,
    verify_verdict_binding,
)


def card(i: int, scope: str = "overbuilt", text: str | None = None) -> RuleCard:
    return RuleCard(
        id=f"r{i:02d}",
        scope=scope,
        text=text or f"rule {i}",
        adr="shadow-test passed",
        approved_by="owner",
    )


def test_promote_requires_human_approval():
    reg = Registry()
    with pytest.raises(ApprovalRequired):
        reg.promote(card(1), approved=False)
    assert reg.active() == []
    reg.promote(card(1), approved=True)
    assert [c.id for c in reg.active()] == ["r01"]


def test_prune_requires_human_approval():
    reg = Registry([card(1)])
    with pytest.raises(ApprovalRequired):
        reg.prune("overbuilt", "r01", approved=False)
    assert len(reg.active()) == 1
    reg.prune("overbuilt", "r01", approved=True)
    assert reg.active() == []


def test_rule_count_cap_is_16_per_scope():
    reg = Registry()
    for i in range(MAX_RULES_PER_SCOPE):
        reg.promote(card(i), approved=True)
    assert len(reg.active("overbuilt")) == 16
    with pytest.raises(CapExceeded):
        reg.promote(card(99), approved=True)
    assert len(reg.active("overbuilt")) == 16
    # Another scope has its own budget.
    reg.promote(card(99, scope="docs"), approved=True)
    # Pruning frees a slot.
    reg.prune("overbuilt", "r00", approved=True)
    reg.promote(card(99), approved=True)
    assert len(reg.active("overbuilt")) == 16


def test_byte_cap_is_4kb_per_scope():
    reg = Registry()
    reg.promote(card(1, text="x" * 3000), approved=True)
    before = reg.scope_bytes("overbuilt")
    assert before <= MAX_BYTES_PER_SCOPE
    with pytest.raises(CapExceeded):
        reg.promote(card(2, text="y" * 2000), approved=True)
    assert [c.id for c in reg.active("overbuilt")] == ["r01"]
    assert reg.scope_bytes("overbuilt") == before


def test_ruleset_hash_is_deterministic_and_order_independent():
    a = Registry()
    b = Registry()
    for i in (3, 1, 2):
        a.promote(card(i), approved=True)
    for i in (1, 2, 3):
        b.promote(card(i), approved=True)
    assert a.ruleset_hash() == b.ruleset_hash()
    assert len(a.ruleset_hash()) == 64
    int(a.ruleset_hash(), 16)
    b.promote(card(4), approved=True)
    assert a.ruleset_hash() != b.ruleset_hash()


def test_ruleset_hash_matches_canonical_sha256():
    reg = Registry([card(2), card(1)])
    rows = [c.to_dict() for c in sorted(reg.active(), key=lambda c: (c.scope, c.id))]
    payload = json.dumps(
        {"version": 1, "rules": rows}, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    assert reg.ruleset_hash() == hashlib.sha256(payload).hexdigest()


def test_registry_roundtrip(tmp_path):
    reg = Registry([card(1), card(2, scope="docs")])
    path = tmp_path / "registry.json"
    reg.save(path)
    loaded = Registry.load(path)
    assert loaded.ruleset_hash() == reg.ruleset_hash()
    assert Registry.load(tmp_path / "missing.json").active() == []


def test_duplicate_rule_rejected():
    reg = Registry([card(1)])
    with pytest.raises(RatchetError):
        reg.promote(card(1), approved=True)


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert f"overbuilt-ratchet {__version__}" in capsys.readouterr().out


def test_cli_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    for name in ("scout", "scan", "extract", "shadow-test", "ratchet", "--dry-run"):
        assert name in out


def test_cli_dry_run_is_default_and_does_not_save(tmp_path, capsys):
    path = tmp_path / "registry.json"
    args = [
        "ratchet",
        "--registry",
        str(path),
        "promote",
        "--scope",
        "s",
        "--id",
        "a",
        "--text",
        "t",
        "--adr",
        "why",
        "--by",
        "owner",
    ]
    assert main([*args, "--approved"]) == 0
    assert not path.exists()
    assert "dry-run" in capsys.readouterr().out
    assert main(["--no-dry-run", *args, "--approved"]) == 0
    assert path.exists()


def test_cli_promote_without_approval_fails(tmp_path):
    path = tmp_path / "registry.json"
    rc = main(
        [
            "--no-dry-run",
            "ratchet",
            "--registry",
            str(path),
            "promote",
            "--scope",
            "s",
            "--id",
            "a",
            "--text",
            "t",
            "--adr",
            "why",
            "--by",
            "owner",
        ]
    )
    assert rc == 1
    assert not path.exists()


@pytest.mark.parametrize("stage", ["scout", "scan", "extract", "shadow-test", "ratchet"])
def test_cli_stage_is_wired(stage, capsys):
    with pytest.raises(SystemExit) as exc:
        main([stage, "--help"])
    assert exc.value.code == 0
    assert stage in capsys.readouterr().out


def test_cli_unknown_command_fails():
    with pytest.raises(SystemExit) as exc:
        main(["no-such-stage"])
    assert exc.value.code == 2


def test_verdict_diff_sha256_binding_and_fail_closed():
    diff = "diff --git a/a.py b/a.py\n+x = 1\n"
    diff_bytes = diff.encode("utf-8")
    rules_hash = hashlib.sha256(b"rules").hexdigest()
    rec = bind_verdict_to_diff("clean", diff, reviewer="claude-reviewer", ruleset_sha256=rules_hash)
    assert rec["verdict"] == "CLEAN"
    assert rec["diff_sha256"] == compute_diff_sha256(diff_bytes)
    assert verify_verdict_binding(rec, diff, expected_ruleset_sha256=rules_hash) == (True, "ok")
    assert verify_verdict_binding(rec, diff_bytes) == (True, "ok")

    ok, msg = verify_verdict_binding(rec, diff + "+y = 2\n")
    assert ok is False
    assert "diff_sha256 mismatch" in msg

    ok, msg = verify_verdict_binding(rec, diff, expected_ruleset_sha256="0" * 64)
    assert ok is False
    assert "ruleset_sha256 mismatch" in msg

    ok, msg = verify_verdict_binding(
        {"verdict": "CLEAN", "reviewer": "claude", "diff_sha256": compute_diff_sha256(diff)},
        diff,
        expected_ruleset_sha256=rules_hash,
    )
    assert ok is False
    assert "missing or malformed ruleset_sha256" in msg

    ok, msg = verify_verdict_binding({"diff_sha256": compute_diff_sha256(diff)}, diff)
    assert ok is False
    assert "missing or empty verdict" in msg

    ok, msg = verify_verdict_binding(
        {"verdict": "CLEAN", "reviewer": "   ", "diff_sha256": compute_diff_sha256(diff)}, diff
    )
    assert ok is False
    assert "missing or empty reviewer" in msg

    ok, msg = verify_verdict_binding("not-a-dict", diff)  # type: ignore[arg-type]
    assert ok is False
    assert "invalid verdict record" in msg

    ok, msg = verify_verdict_binding(rec, None)  # type: ignore[arg-type]
    assert ok is False
    assert "must be str or bytes" in msg

    ok, msg = verify_verdict_binding(rec, "\ud800")
    assert ok is False
    assert "not valid UTF-8" in msg

    ok, msg = verify_verdict_binding(rec, b"+\xff")
    assert ok is False
    assert "not valid UTF-8" in msg

    with pytest.raises(RatchetError, match="not valid UTF-8"):
        bind_verdict_to_diff("CLEAN", b"+\xff", reviewer="claude")

    ok, msg = verify_verdict_binding(
        {
            "verdict": "CLEAN",
            "reviewer": "claude",
            "diff_sha256": compute_diff_sha256(diff),
            "ruleset_sha256": None,
        },
        diff,
    )
    assert ok is False
    assert "missing or malformed ruleset_sha256" in msg

    ok, msg = verify_verdict_binding(
        {
            "verdict": "CLEAN",
            "reviewer": "claude",
            "diff_sha256": compute_diff_sha256(diff),
            "ruleset_sha256": "bad",
        },
        diff,
    )
    assert ok is False
    assert "missing or malformed ruleset_sha256" in msg

    ok, msg = verify_verdict_binding(
        {"verdict": "CLEAN", "reviewer": "claude", "diff_sha256": "bad"}, diff
    )
    assert ok is False
    assert "malformed diff_sha256" in msg

    with pytest.raises(RatchetError):
        bind_verdict_to_diff("CLEAN", diff, reviewer="claude", ruleset_sha256="NOT_HEX")
