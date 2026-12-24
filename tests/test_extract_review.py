"""Offline tests for Stage 2b extract and Stage 4 ratchet review."""

from __future__ import annotations

import json
from pathlib import Path

from overbuilt_ratchet import cli, extract, ratchet
from overbuilt_ratchet.models import RuleCard


def _scan_entry(
    repo: str,
    *,
    license_id: str | None = "MIT",
    dedupe_status: str = "ok",
    findings: list[dict] | None = None,
    fp_candidates: list[dict] | None = None,
) -> dict:
    return {
        "repo": repo,
        "head_sha": "a" * 40,
        "license": license_id,
        "issue_dedupe_status": dedupe_status,
        "posture": {
            "sha_pinned_actions": 3,
            "workflows_with_permissions": 2,
            "workflows_total": 2,
            "jobs_with_timeout": 2,
            "jobs_total": 2,
            "digest_pinned_docker_froms": 1,
        },
        "verified_findings": findings
        if findings is not None
        else [
            {
                "kind": "unpinned_action",
                "file": ".github/workflows/ci.yml",
                "line": 12,
                "detail": "unpinned GitHub Action 'actions/setup-python@v5'\nHappy to open a PR!",
                "verification": "content_matched",
            },
            {
                "kind": "unpinned_action",
                "file": "bad\nname.yml",
                "line": 1,
                "detail": "hostile filename with newline must be skipped individually",
                "verification": "content_matched",
            },
            {
                "kind": "hardcoded_secret",
                "file": "config.py",
                "line": 1,
                "detail": "[redacted secret finding]",
                "verification": "content_redacted",
            },
            {
                "kind": "misc_hint",
                "file": "README.md",
                "line": 5,
                "detail": "location-only item",
                "verification": "location_only",
            },
        ],
        "deduped_findings": [],
        "deduped_count": 0,
        "unverified_count": 0,
        **({"fp_candidates": fp_candidates} if fp_candidates is not None else {}),
    }


def test_extract_enforces_agpl_secret_dedupe_and_schema_contract() -> None:
    scan_results = [
        _scan_entry("org/ok-mit"),
        _scan_entry("org/agpl-repo", license_id="AGPL-3.0"),
        _scan_entry("org/affero-repo", license_id="GNU Affero General Public License v3.0"),
        _scan_entry("org/none-lic", license_id=None),
        _scan_entry("org/empty-lic", license_id=""),
        _scan_entry("org/other-lic", license_id="OTHER"),
        _scan_entry("org/unknown-lic", license_id="UNKNOWN"),
        _scan_entry("org/unknown-ws-lic", license_id=" unknown "),
        _scan_entry("org/none-str-lic", license_id="NONE"),
        _scan_entry("org/noassert-lic", license_id="NOASSERTION"),
        _scan_entry("org/truncated-repo", dedupe_status="truncated"),
        _scan_entry("org/unavailable-repo", dedupe_status="unavailable"),
        _scan_entry(
            "org/fp-source",
            findings=[],
            fp_candidates=[
                {
                    "file": ".github/workflows/local.yml",
                    "line": 8,
                    "kind": "unpinned_action",
                    "proposed_check": "skip ./local action paths",
                    "summary": "Local action false positive",
                },
                {
                    "file": ".github/workflows/local.yml",
                    "line": 8,
                    "kind": "unpinned_action",
                    "proposed_check": "different check must get different id",
                    "summary": "Local action false positive v2",
                },
            ],
        ),
    ]
    proposals = extract.extract(scan_results)
    assert len(proposals) == 3

    draft = proposals[0]
    assert draft["kind"] == "repo_issue_draft"
    assert draft["source_repo"] == "org/ok-mit"
    assert draft["status"] == "draft"
    assert draft["evidence"] == [".github/workflows/ci.yml:12"]
    assert "Spotted with overbuilt" in draft["body"]
    assert "3 SHA-pinned GitHub Action(s)" in draft["body"]
    assert "hardcoded_secret" not in draft["body"]
    assert "misc_hint" not in draft["body"]
    assert "@v5" not in draft["body"]
    assert "(at)v5" in draft["body"]
    assert "\nHappy to open a PR!" not in draft["body"]
    extract.validate_proposal(draft)

    # Changing only finding detail on the same SHA/line must produce a distinct draft ID
    alt_entry = _scan_entry(
        "org/ok-mit",
        findings=[
            {
                "kind": "unpinned_action",
                "file": ".github/workflows/ci.yml",
                "line": 12,
                "detail": "unpinned GitHub Action 'actions/setup-python@v4'",
                "verification": "content_matched",
            }
        ],
    )
    alt_draft = extract.extract([alt_entry])[0]
    assert alt_draft["id"] != draft["id"]

    fp1, fp2 = proposals[1], proposals[2]
    assert fp1["id"] != fp2["id"]
    assert fp1["kind"] == "overbuilt_fp_fix"
    assert fp1["source_repo"] == "org/fp-source"
    assert fp1["source_license"] == "MIT"
    assert fp1["evidence"] == [".github/workflows/local.yml:8"]
    extract.validate_proposal(fp1)
    extract.validate_proposal(fp2)


def test_render_review_summary_classifies_promotable_held_and_prune() -> None:
    reg = ratchet.Registry(
        [
            RuleCard(id="stale", scope="ci", text="old rule", adr="a", approved_by="owner"),
            RuleCard(id="noisy", scope="ci", text="noisy rule", adr="b", approved_by="owner"),
            RuleCard(id="good", scope="ci", text="solid rule", adr="c", approved_by="owner"),
        ]
    )
    proposals = [
        {"id": "p-pass", "kind": "overbuilt_fp_fix", "source_repo": "org/a"},
        {"id": "p-fail", "kind": "overbuilt_new_rule", "source_repo": "org/b"},
        {"id": "p-none", "kind": "repo_issue_draft", "source_repo": "org/c"},
    ]
    shadow_rows = [
        {
            "proposal_id": "p-pass",
            "passes_gate": True,
            "true_positives": 1,
            "false_positives": 0,
            "regressions": 0,
        },
        {
            "proposal_id": "p-fail",
            "passes_gate": False,
            "true_positives": 1,
            "false_positives": 2,
            "regressions": 0,
        },
    ]
    metrics = {
        "ci:stale": {"last_hit_days": 120},
        "noisy": {"dismissals": 4},
        "ci:good": {"last_hit_days": 5, "dismissals": 0},
    }
    md, data = ratchet.render_review_summary(reg, proposals, shadow_rows, rule_metrics=metrics)
    assert [x["id"] for x in data["promotable"]] == ["p-pass"]
    assert [x["id"] for x in data["held"]] == ["p-fail", "p-none"]
    assert sorted(x["id"] for x in data["prune_candidates"]) == ["noisy", "stale"]
    assert "## Promotable (1)" in md
    assert "no hits in 120d" in md
    assert "4 dismissals" in md


def test_cli_extract_and_review_respect_dry_run(tmp_path: Path) -> None:
    scan_file = tmp_path / "scan.json"
    scan_file.write_text(json.dumps([_scan_entry("org/ok")]), encoding="utf-8")
    prop_out = tmp_path / "proposals.json"
    rev_out = tmp_path / "review.md"
    rev_json = tmp_path / "review.json"
    reg_file = tmp_path / "registry.json"

    assert cli.main(["extract", str(scan_file), "--out", str(prop_out)]) == 0
    assert not prop_out.exists()
    assert cli.main(["--no-dry-run", "extract", str(scan_file), "--out", str(prop_out)]) == 0
    assert prop_out.exists()

    assert (
        cli.main(
            [
                "ratchet",
                "--registry",
                str(reg_file),
                "review",
                "--proposals",
                str(prop_out),
                "--shadow",
                str(tmp_path / "missing-shadow.json"),
                "--out",
                str(rev_out),
                "--json-out",
                str(rev_json),
            ]
        )
        == 0
    )
    assert not rev_out.exists()
    assert not rev_json.exists()
    assert (
        cli.main(
            [
                "--no-dry-run",
                "ratchet",
                "--registry",
                str(reg_file),
                "review",
                "--proposals",
                str(prop_out),
                "--shadow",
                str(tmp_path / "missing-shadow.json"),
                "--out",
                str(rev_out),
                "--json-out",
                str(rev_json),
            ]
        )
        == 0
    )
    assert rev_out.exists()
    assert rev_json.exists()
    assert "overbuilt-ratchet Review Summary" in rev_out.read_text(encoding="utf-8")
    summary_data = json.loads(rev_json.read_text(encoding="utf-8"))
    assert "ruleset_sha256" in summary_data
    assert len(summary_data["held"]) == 1


def test_extract_long_path_preserves_line_and_truncates_over_ten() -> None:
    long_path = "a/" * 90 + "workflow.yml"
    findings = [
        {
            "kind": "unpinned_action",
            "file": long_path,
            "line": 42,
            "detail": f"finding {i}",
            "verification": "content_matched",
        }
        for i in range(12)
    ]
    proposals = extract.extract([_scan_entry("org/many", findings=findings)])
    assert len(proposals) == 1
    draft = proposals[0]
    assert ":42`" in draft["body"]
    assert "... and 2 more items." in draft["body"]
    assert draft["title"] == "Small CI/hygiene note (12 pinned items)"
    extract.validate_proposal(draft)


def test_cli_review_warns_missing_proposals_and_rejects_bad_metrics(tmp_path: Path, capsys) -> None:
    reg_file = tmp_path / "registry.json"
    missing_props = tmp_path / "does-not-exist.json"
    bad_metrics = tmp_path / "metrics.json"
    bad_metrics.write_text("[]", encoding="utf-8")

    assert (
        cli.main(
            [
                "ratchet",
                "--registry",
                str(reg_file),
                "review",
                "--proposals",
                str(missing_props),
            ]
        )
        == 0
    )
    err = capsys.readouterr().err
    assert "warning: proposals file not found" in err

    assert (
        cli.main(
            [
                "ratchet",
                "--registry",
                str(reg_file),
                "review",
                "--proposals",
                str(missing_props),
                "--metrics",
                str(bad_metrics),
            ]
        )
        == 1
    )
    err = capsys.readouterr().err
    assert "expected JSON object" in err
