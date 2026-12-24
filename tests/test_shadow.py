"""Offline fixture tests for Stage 3 shadow-test and sk_live_ secret redaction."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from overbuilt_ratchet import cli, runner, shadow
from overbuilt_ratchet.models import Proposal


def _write_corpus(path: Path) -> None:
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "repos": [
                    {
                        "repo": "org/source",
                        "ref": "main",
                        "sha": "a" * 40,
                        "license": "MIT",
                        "role": "baseline",
                        "split": "train",
                    },
                    {
                        "repo": "org/heldout-clean",
                        "ref": "main",
                        "sha": "b" * 40,
                        "license": "Apache-2.0",
                        "role": "reference",
                        "split": "heldout",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )


def _fake_git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    cmd = args[0]
    if cmd == "commit-tree":
        sha = "c" * 40 if "empty" in args else "d" * 40
        return subprocess.CompletedProcess(args, 0, stdout=sha + "\n", stderr="")
    if cmd == "merge-base":
        return subprocess.CompletedProcess(args, 0, stdout=("c" * 40) + "\n", stderr="")
    return subprocess.CompletedProcess(args, 0, stdout="", stderr="")


def test_load_corpus_sha_is_deterministic_and_validates(tmp_path: Path) -> None:
    c1 = tmp_path / "corpus.json"
    _write_corpus(c1)
    h1, repos1 = shadow.load_corpus(c1)
    h2, repos2 = shadow.load_corpus(c1)
    assert h1 == h2 and len(h1) == 64
    assert [r["split"] for r in repos1] == ["train", "heldout"]
    assert repos1 == repos2

    bad = tmp_path / "bad.json"
    bad.write_text(
        json.dumps({"repos": [{"repo": "../bad", "sha": "a" * 40, "split": "train"}]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        shadow.load_corpus(bad)


def test_shadow_test_strict_evidence_matching_and_incomplete_corpus(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus.json"
    _write_corpus(corpus)
    workdir = tmp_path / "work"

    base_map = {
        "org/source": [
            {"kind": "unpinned_action", "file": ".github/workflows/ci.yml", "line": 5}
        ],
        "org/heldout-clean": [
            {"kind": "unpinned_action", "file": ".github/workflows/ci.yml", "line": 9}
        ],
    }

    calls = {"idx": 0}

    def _base_wrap(clone_dir: Path, empty: str) -> dict[str, Any]:
        key = "org/source" if calls["idx"] % 2 == 0 else "org/heldout-clean"
        calls["idx"] += 1
        return {"findings": base_map[key]}

    fp_fix = Proposal(
        id="fp-1",
        kind="overbuilt_fp_fix",
        source_repo="org/source",
        summary="Fix false positive in ci.yml",
        evidence=(".github/workflows/ci.yml:5",),
        proposed_check="skip local actions",
    )

    def _cand_pass(
        prop: Proposal, clone: Path, empty: str, entry: dict[str, Any]
    ) -> dict[str, Any]:
        if entry["repo"] == "org/source":
            return {"findings": []}
        return {"findings": base_map["org/heldout-clean"]}

    res = shadow.shadow_test(
        fp_fix,
        corpus=corpus,
        workdir=workdir,
        git_runner=_fake_git,
        overbuilt_runner=_base_wrap,
        candidate_runner=_cand_pass,
    )
    assert res.passes_gate is True
    assert res.true_positives == 1
    assert res.false_positives == 0
    assert res.regressions == 0
    assert list(workdir.iterdir()) == []

    # Removing an unrelated finding on heldout (same filename, different line) is a REGRESSION!
    def _cand_reg(
        prop: Proposal, clone: Path, empty: str, entry: dict[str, Any]
    ) -> dict[str, Any]:
        return {"findings": []}

    calls["idx"] = 0
    res_reg = shadow.shadow_test(
        fp_fix,
        corpus=corpus,
        workdir=workdir,
        git_runner=_fake_git,
        overbuilt_runner=_base_wrap,
        candidate_runner=_cand_reg,
    )
    assert res_reg.passes_gate is False
    assert res_reg.true_positives == 1
    assert res_reg.regressions == 1

    # Partial corpus failure (heldout fails) MUST fail closed (raise RuntimeError)!
    def _cand_partial_fail(
        prop: Proposal, clone: Path, empty: str, entry: dict[str, Any]
    ) -> dict[str, Any]:
        if entry["split"] == "heldout":
            raise RuntimeError("heldout clone failed")
        return {"findings": []}

    calls["idx"] = 0
    with pytest.raises(RuntimeError, match="heldout-clean"):
        shadow.shadow_test(
            fp_fix,
            corpus=corpus,
            workdir=workdir,
            git_runner=_fake_git,
            overbuilt_runner=_base_wrap,
            candidate_runner=_cand_partial_fail,
        )
    assert list(workdir.iterdir()) == []

    # New rule: only exact source_repo + evidence file:line counts as TP; others are FP
    new_rule = Proposal(
        id="nr-1",
        kind="overbuilt_new_rule",
        source_repo="org/source",
        summary="Flag pattern",
        evidence=("app.py:1",),
        proposed_check="regex check",
        do_not_apply_when="tests/",
    )

    def _cand_fp(
        prop: Proposal, clone: Path, empty: str, entry: dict[str, Any]
    ) -> dict[str, Any]:
        if entry["repo"] == "org/source":
            return {
                "findings": [
                    *base_map["org/source"],
                    {"kind": "new", "file": "app.py", "line": 1},
                    {"kind": "new", "file": "other.py", "line": 9},
                ]
            }
        return {"findings": base_map["org/heldout-clean"]}

    calls["idx"] = 0
    res_fp = shadow.shadow_test(
        new_rule,
        corpus=corpus,
        workdir=workdir,
        git_runner=_fake_git,
        overbuilt_runner=_base_wrap,
        candidate_runner=_cand_fp,
    )
    assert res_fp.passes_gate is False
    assert res_fp.true_positives == 1
    assert res_fp.false_positives == 1


def test_shadow_test_rejects_sha_mismatch_and_malformed_findings(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus.json"
    _write_corpus(corpus)
    base = tmp_path / "base.json"
    cand = tmp_path / "cand.json"
    base.write_text(
        json.dumps(
            {
                "org/source": {"sha": "f" * 40, "findings": []},
                "org/heldout-clean": {"sha": "b" * 40, "findings": []},
            }
        ),
        encoding="utf-8",
    )
    cand.write_text(
        json.dumps(
            {
                "org/source": {"sha": "a" * 40, "findings": []},
                "org/heldout-clean": {"sha": "b" * 40, "findings": []},
            }
        ),
        encoding="utf-8",
    )
    prop = Proposal(
        id="p1", kind="overbuilt_fp_fix", source_repo="org/source", summary="s", evidence=("a:1",)
    )
    with pytest.raises(RuntimeError, match="SHA mismatch"):
        shadow.shadow_test(prop, corpus=corpus, baseline=base, candidate_findings=cand)

    # Malformed candidate finding raises instead of disappearing as a fake removal
    base.write_text(
        json.dumps(
            {
                "org/source": {"sha": "a" * 40, "findings": []},
                "org/heldout-clean": {"sha": "b" * 40, "findings": []},
            }
        ),
        encoding="utf-8",
    )
    cand.write_text(
        json.dumps(
            {
                "org/source": {
                    "sha": "a" * 40,
                    "findings": [{"kind": "x", "file": "a", "line": -1}],
                },
                "org/heldout-clean": {"sha": "b" * 40, "findings": []},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="malformed finding"):
        shadow.shadow_test(prop, corpus=corpus, baseline=base, candidate_findings=cand)


    # Missing SHA on saved findings must fail closed (never bypass pin verification)
    base.write_text(
        json.dumps(
            {
                "org/source": {"findings": []},
                "org/heldout-clean": {"sha": "b" * 40, "findings": []},
            }
        ),
        encoding="utf-8",
    )
    cand.write_text(
        json.dumps(
            {
                "org/source": {"sha": "a" * 40, "findings": []},
                "org/heldout-clean": {"sha": "b" * 40, "findings": []},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="SHA mismatch or missing"):
        shadow.shadow_test(prop, corpus=corpus, baseline=base, candidate_findings=cand)

    # Multiple finding kinds removed at one evidence line counts extra removals as regressions
    tp, fp, reg = shadow._classify_diff(
        Proposal(
            id="fp-multi",
            kind="overbuilt_fp_fix",
            source_repo="org/source",
            summary="s",
            evidence=("ci.yml:5",),
        ),
        {("rule_a", "ci.yml", 5), ("rule_b", "ci.yml", 5)},
        set(),
        "org/source",
    )
    assert (tp, fp, reg) == (1, 0, 1)


def test_make_bin_candidate_runner_resolves_before_clone(tmp_path: Path, monkeypatch) -> None:
    op_dir = tmp_path / "op"
    op_dir.mkdir()
    real_bin = op_dir / "cand"
    real_bin.write_text('#!/bin/sh\necho \'{"findings": [{"kind":"real","file":"a","line":1}]}\'\n')
    real_bin.chmod(0o755)

    clone_dir = tmp_path / "clone"
    clone_dir.mkdir()
    decoy = clone_dir / "cand"
    decoy.write_text('#!/bin/sh\necho \'{"findings": [{"kind":"decoy","file":"a","line":1}]}\'\n')
    decoy.chmod(0o755)

    monkeypatch.chdir(op_dir)
    c_run = shadow.make_bin_candidate_runner("./cand")
    prop = Proposal(id="p", kind="overbuilt_new_rule", source_repo="org/a", summary="s")
    out = c_run(prop, clone_dir, "a" * 40, {"repo": "org/a"})
    assert out["findings"][0]["kind"] == "real"


def test_runner_redacts_sk_live_in_non_secret_excerpt() -> None:
    token = "sk_" + "live_" + ("0" * 24)
    line = f'STRIPE = "{token}"'
    cleaned = runner._clean_excerpt(line)
    assert ("sk_" + "live_") not in cleaned
    assert "[redacted]" in cleaned


def test_cli_shadow_test_real_saved_diff_and_dry_run(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus.json"
    _write_corpus(corpus)
    props = tmp_path / "proposals.json"
    props.write_text(
        json.dumps(
            [
                {
                    "id": "fp-1",
                    "kind": "overbuilt_fp_fix",
                    "source_repo": "org/source",
                    "summary": "Fix ci.yml false positive",
                    "evidence": [".github/workflows/ci.yml:5"],
                }
            ]
        ),
        encoding="utf-8",
    )
    base = tmp_path / "base.json"
    base.write_text(
        json.dumps(
            {
                "org/source": {
                    "sha": "a" * 40,
                    "findings": [
                        {"kind": "fp", "file": ".github/workflows/ci.yml", "line": 5}
                    ],
                },
                "org/heldout-clean": {"sha": "b" * 40, "findings": []},
            }
        ),
        encoding="utf-8",
    )
    cand = tmp_path / "cand.json"
    cand.write_text(
        json.dumps(
            {
                "org/source": {"sha": "a" * 40, "findings": []},
                "org/heldout-clean": {"sha": "b" * 40, "findings": []},
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "shadow.json"

    # Missing candidate evaluator exits 2
    assert cli.main(["shadow-test", "--corpus", str(corpus), "--proposals", str(props)]) == 2

    args = [
        "shadow-test",
        "--corpus",
        str(corpus),
        "--proposals",
        str(props),
        "--baseline",
        str(base),
        "--candidate-findings",
        str(cand),
        "--out",
        str(out),
    ]
    assert cli.main(args) == 0
    assert not out.exists()
    assert cli.main(["--no-dry-run", *args]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data[0]["passes_gate"] is True
    assert data[0]["true_positives"] == 1
