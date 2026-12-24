# overbuilt-ratchet

Ratcheted OSS rule harvester and shadow-tester for [overbuilt](https://github.com/rivendale/overbuilt).

`overbuilt` is a fast, offline, deterministic, zero-LLM CLI that maintainers can trust in CI. `overbuilt-ratchet` sits beside it and learns from real repos without ever changing that: it finds patterns and false positives across public OSS repos, proves them against a pinned corpus, and proposes only what a human approves.

## Pipeline

```text
scout  ->  scan / extract  ->  shadow-test  ->  ratchet
```

1. **scout**: rank active, issue-responsive public repos; skip repos that forbid AI-assisted reports.
2. **scan / extract**: run `overbuilt` read-only on pinned clones, verify and dedupe findings, and emit structured proposals (`overbuilt_fp_fix`, `overbuilt_new_rule`, `repo_issue_draft`). Any LLM pass is proposal-only.
3. **shadow-test**: run each proposal across the pinned corpus in `evals/corpus.json` and diff against the `overbuilt` baseline. Promotion bar: zero false positives, zero regressions, real signal.
4. **ratchet**: a human approves each promotion or pruning. Active rules are capped at 16 rules and 4 KB per scope, and every run can pin the SHA-256 of the active ruleset.

Approved outputs are a PR to `overbuilt`, an issue draft for a repo, or a pruned rule.

## Non-goals

- No LLM, network scraping, or API keys inside `overbuilt`.
- No auto-posting issues, comments, or PRs. Dry-run is the default.
- No self-rewriting prompts, skills, or rules without a shadow-test and human sign-off.
- No unbounded rule growth: caps force pruning.

## Quickstart

```bash
pip install -e ".[dev]"
overbuilt-ratchet --version
overbuilt-ratchet --help

# stage 4 registry (implemented)
overbuilt-ratchet ratchet status
overbuilt-ratchet ratchet promote --scope overbuilt --id pin-mcp --text "pin MCP servers" \
  --adr "shadow-test passed on corpus" --by owner --approved          # dry-run: nothing saved
overbuilt-ratchet --no-dry-run ratchet promote ... --approved          # saves .ratchet/registry.json
```

`scout`, `scan`, `extract`, and `shadow-test` are typed stubs that exit 2 until implemented. See [GEMINI_HANDOFF.md](GEMINI_HANDOFF.md) for the MVP plan and [AGENTS.md](AGENTS.md) for contributor rules.

## Status

Pre-alpha scaffold (0.1.0). The ratchet registry is implemented and tested; the earlier stages are stubs.

## License

MIT
