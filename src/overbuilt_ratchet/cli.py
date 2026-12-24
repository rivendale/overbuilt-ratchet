"""Command-line interface for overbuilt-ratchet.

Dry-run is the default for every subcommand: nothing is written outside the working
directory's `.ratchet/` folder, and nothing is ever posted to GitHub by this tool.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from overbuilt_ratchet import __version__, extract, ratchet, runner, scout, shadow

DEFAULT_REGISTRY = ".ratchet/registry.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="overbuilt-ratchet",
        description=(
            "Ratcheted OSS rule harvester and shadow-tester for overbuilt (dry-run by default)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--dry-run",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="preview only (default); --no-dry-run allows local writes",
    )
    sub = parser.add_subparsers(dest="command", metavar="command")

    p_scout = sub.add_parser("scout", help="stage 1: rank responsive public OSS repos")
    p_scout.add_argument("--query", action="append", default=[], help="search query (repeatable)")
    p_scout.add_argument("--min-stars", type=int, default=15)
    p_scout.add_argument("--active-days", type=int, default=30)
    p_scout.add_argument(
        "--exclude", action="append", default=[], help="repo owner/name to skip (repeatable)"
    )
    p_scout.add_argument(
        "--out", default="candidates.json", help="output JSON path (written with --no-dry-run)"
    )

    p_scan = sub.add_parser("scan", help="stage 2a: run overbuilt read-only on candidates")
    p_scan.add_argument("candidates", nargs="?", default="candidates.json")
    p_scan.add_argument("--top", type=int, default=10)
    p_scan.add_argument(
        "--out",
        default=".ratchet/scan.json",
        help="output JSON path (written with --no-dry-run)",
    )
    p_scan.add_argument(
        "--workdir",
        default=".ratchet/tmp",
        help="temp directory for isolated shallow clones",
    )

    p_extract = sub.add_parser("extract", help="stage 2b: build structured proposals")
    p_extract.add_argument("scan_results", nargs="?", default=".ratchet/scan.json")
    p_extract.add_argument(
        "--out",
        default="proposals.json",
        help="output JSON path (written with --no-dry-run)",
    )

    p_shadow = sub.add_parser("shadow-test", help="stage 3: test proposals on the pinned corpus")
    p_shadow.add_argument("--corpus", default="evals/corpus.json")
    p_shadow.add_argument("--proposals", default="proposals.json")
    p_shadow.add_argument("--baseline", default=None, help="optional saved baseline JSON")
    p_shadow.add_argument(
        "--candidate-bin",
        default=None,
        help="candidate overbuilt-compatible executable to evaluate against the corpus",
    )
    p_shadow.add_argument(
        "--candidate-findings",
        default=None,
        help="saved candidate findings JSON map keyed by repo",
    )
    p_shadow.add_argument(
        "--out",
        default=".ratchet/shadow.json",
        help="output JSON path (written with --no-dry-run)",
    )
    p_shadow.add_argument(
        "--workdir",
        default=".ratchet/tmp",
        help="temp directory for isolated shallow clones",
    )

    p_ratchet = sub.add_parser("ratchet", help="stage 4: capped, human-approved rule registry")
    p_ratchet.add_argument("--registry", default=DEFAULT_REGISTRY)
    rsub = p_ratchet.add_subparsers(dest="ratchet_command", metavar="action")
    rsub.add_parser("status", help="show scopes, counts, bytes, and the ruleset SHA-256")
    rsub.add_parser("list", help="list active rules")

    p_promote = rsub.add_parser("promote", help="activate a rule (needs --approved)")
    p_promote.add_argument("--scope", required=True)
    p_promote.add_argument("--id", required=True)
    p_promote.add_argument("--text", required=True)
    p_promote.add_argument("--adr", required=True, help="one line: why this rule is promoted")
    p_promote.add_argument("--by", required=True, help="who approved it")
    p_promote.add_argument("--approved", action="store_true", help="confirm human approval")

    p_prune = rsub.add_parser("prune", help="remove a rule (needs --approved)")
    p_prune.add_argument("--scope", required=True)
    p_prune.add_argument("--id", required=True)
    p_prune.add_argument("--approved", action="store_true", help="confirm explicit human approval")

    p_review = rsub.add_parser("review", help="render Markdown + JSON review summary")
    p_review.add_argument("--proposals", default="proposals.json")
    p_review.add_argument("--shadow", default=".ratchet/shadow.json")
    p_review.add_argument("--metrics", default=None, help="optional rule metrics JSON")
    p_review.add_argument(
        "--out",
        default=".ratchet/review.md",
        help="output Markdown path (written with --no-dry-run)",
    )
    p_review.add_argument(
        "--json-out",
        default=".ratchet/review.json",
        help="output JSON summary path (written with --no-dry-run)",
    )
    return parser


def _not_implemented(stage: str) -> int:
    print(f"{stage}: not implemented yet (see GEMINI_HANDOFF.md)", file=sys.stderr)
    return 2


def _run_ratchet(args: argparse.Namespace) -> int:
    reg = ratchet.Registry.load(args.registry)
    action = args.ratchet_command or "status"
    if action == "status":
        print(f"registry: {args.registry}")
        print(f"ruleset-sha256: {reg.ruleset_hash()}")
        for scope in reg.scopes():
            n = len(reg.active(scope))
            print(
                f"  {scope}: {n}/{ratchet.MAX_RULES_PER_SCOPE} rules, "
                f"{reg.scope_bytes(scope)}/{ratchet.MAX_BYTES_PER_SCOPE} bytes"
            )
        if not reg.scopes():
            print("  (no active rules)")
        return 0
    if action == "list":
        for card in reg.active():
            print(f"{card.scope}\t{card.id}\t{card.text}")
        return 0
    if action == "review":
        try:
            prop_path = Path(args.proposals)
            if not prop_path.exists():
                print(
                    f"ratchet review: warning: proposals file not found: {prop_path}",
                    file=sys.stderr,
                )
                proposals = []
            else:
                proposals = json.loads(prop_path.read_text(encoding="utf-8"))
            if not isinstance(proposals, list):
                raise ValueError(f"{prop_path}: expected JSON array")
            shadow_path = Path(args.shadow)
            shadow_rows = (
                json.loads(shadow_path.read_text(encoding="utf-8")) if shadow_path.exists() else []
            )
            if not isinstance(shadow_rows, list):
                raise ValueError(f"{shadow_path}: expected JSON array")
            metrics = (
                json.loads(Path(args.metrics).read_text(encoding="utf-8"))
                if args.metrics
                else None
            )
            if metrics is not None and not isinstance(metrics, dict):
                raise ValueError(f"{args.metrics}: expected JSON object")
            md_text, summary_json = ratchet.render_review_summary(
                reg, proposals, shadow_rows, rule_metrics=metrics
            )
            if not args.dry_run:
                out_path = Path(args.out)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(md_text, encoding="utf-8")
                json_out = Path(args.json_out)
                json_out.parent.mkdir(parents=True, exist_ok=True)
                json_out.write_text(json.dumps(summary_json, indent=2) + "\n", encoding="utf-8")
        except (OSError, ValueError) as exc:
            print(f"ratchet review: {exc}", file=sys.stderr)
            return 1
        print(md_text, end="")
        if args.dry_run:
            print(
                f"ratchet review: dry-run"
                f" (pass --no-dry-run to write {args.out} and {args.json_out})"
            )
        else:
            print(f"ratchet review: wrote {args.out} and {args.json_out}")
        return 0

    try:
        if action == "promote":
            card = ratchet.RuleCard(
                id=args.id, scope=args.scope, text=args.text, adr=args.adr, approved_by=args.by
            )
            reg.promote(card, approved=args.approved)
        else:
            reg.prune(args.scope, args.id, approved=args.approved)
    except ratchet.RatchetError as exc:
        print(f"ratchet {action}: {exc}", file=sys.stderr)
        return 1

    if args.dry_run:
        print(f"ratchet {action}: ok (dry-run, registry not saved; pass --no-dry-run to save)")
    else:
        reg.save(args.registry)
        print(f"ratchet {action}: saved {args.registry}")
    print(f"ruleset-sha256: {reg.ruleset_hash()}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "ratchet":
        return _run_ratchet(args)
    if args.command == "scout":
        if not args.query:
            print("scout: at least one --query is required", file=sys.stderr)
            return 2
        try:
            candidates = scout.scout(
                args.query,
                min_stars=args.min_stars,
                active_days=args.active_days,
                exclude=args.exclude,
            )
        except (FileNotFoundError, RuntimeError) as exc:
            print(f"scout: {exc}", file=sys.stderr)
            return 1
        for c in candidates:
            print(
                f"{c.score:5.1f}\t{c.repo}\t★{c.stars}"
                f"\tclosed={c.issues_closed_30d}\tpolicy={c.ai_policy}"
            )
        if args.dry_run:
            print(
                f"scout: {len(candidates)} candidate(s)"
                f" (dry-run; pass --no-dry-run to write {args.out})"
            )
        else:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps([c.to_dict() for c in candidates], indent=2) + "\n"
            out_path.write_text(payload, encoding="utf-8")
            print(f"scout: wrote {len(candidates)} candidate(s) to {out_path}")
        return 0
    if args.command == "scan":
        try:
            cands = runner.load_candidates(Path(args.candidates))
            results = runner.scan(cands, workdir=Path(args.workdir), top=args.top)
            if not args.dry_run:
                out_path = Path(args.out)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"scan: {exc}", file=sys.stderr)
            return 1
        for r in results:
            print(
                f"{r['repo']}@{r['head_sha'][:8]}"
                f"\tfindings={len(r['verified_findings'])}"
                f"\tdeduped={r['deduped_count']}"
                f"\tunverified={r['unverified_count']}"
            )
        if args.dry_run:
            print(
                f"scan: {len(results)} repo(s) scanned"
                f" (dry-run; pass --no-dry-run to write {args.out})"
            )
        else:
            print(f"scan: wrote {len(results)} repo result(s) to {args.out}")
        return 0
    if args.command == "shadow-test":
        if not args.candidate_bin and not args.candidate_findings:
            print(
                "shadow-test: pass --candidate-bin or --candidate-findings",
                file=sys.stderr,
            )
            return 2
        try:
            proposals = shadow.load_proposals(Path(args.proposals))
            baseline_path = Path(args.baseline) if args.baseline else None
            cand_path = Path(args.candidate_findings) if args.candidate_findings else None
            cand_runner = (
                shadow.make_bin_candidate_runner(args.candidate_bin)
                if args.candidate_bin
                else None
            )
            results = [
                shadow.shadow_test(
                    prop,
                    corpus=Path(args.corpus),
                    baseline=baseline_path,
                    candidate_findings=cand_path,
                    workdir=Path(args.workdir),
                    candidate_runner=cand_runner,
                ).to_dict()
                for prop in proposals
            ]
            if not args.dry_run:
                out_path = Path(args.out)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"shadow-test: {exc}", file=sys.stderr)
            return 1
        for r in results:
            verdict = "PASS" if r["passes_gate"] else "FAIL"
            print(
                f"{verdict}\t{r['proposal_id']}"
                f"\ttp={r['true_positives']}\tfp={r['false_positives']}"
                f"\treg={r['regressions']}\toverhead={r['max_overhead_ms']}ms"
            )
        if args.dry_run:
            print(
                f"shadow-test: {len(results)} proposal(s)"
                f" (dry-run; pass --no-dry-run to write {args.out})"
            )
        else:
            print(f"shadow-test: wrote {len(results)} result(s) to {args.out}")
        return 0
    if args.command == "extract":
        try:
            scan_data = json.loads(Path(args.scan_results).read_text(encoding="utf-8"))
            proposals = extract.extract(scan_data)
            if not args.dry_run:
                out_path = Path(args.out)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(json.dumps(proposals, indent=2) + "\n", encoding="utf-8")
        except (OSError, ValueError) as exc:
            print(f"extract: {exc}", file=sys.stderr)
            return 1
        for p in proposals:
            refs = len(p.get("evidence", []))
            print(f"{p['id']}\t{p['kind']}\t{p['source_repo']}\t{refs} ref(s)")
        if args.dry_run:
            print(
                f"extract: {len(proposals)} proposal(s)"
                f" (dry-run; pass --no-dry-run to write {args.out})"
            )
        else:
            print(f"extract: wrote {len(proposals)} proposal(s) to {args.out}")
        return 0
    return _not_implemented(args.command)


if __name__ == "__main__":
    raise SystemExit(main())
