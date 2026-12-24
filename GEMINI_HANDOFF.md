# GEMINI_HANDOFF.md: build out `overbuilt-ratchet`

**Repo:** https://github.com/rivendale/overbuilt-ratchet (public, MIT)
**Companion:** [rivendale/overbuilt](https://github.com/rivendale/overbuilt), which stays strictly deterministic, offline, zero-LLM, and CI-safe.
**Tracking:** [rivendale/overbuilt#91](https://github.com/rivendale/overbuilt/issues/91) (Batch 2 false-positive fixes and the deterministic posture summary).
**Starting point:** the 0.1.0 scaffold. The ratchet registry works; `scout`, `scan`, `extract`, and `shadow-test` are typed stubs.

---

## 1. Mission and boundary

Build a lightweight companion tool to `overbuilt` that closes a **ratcheted, human-approved learning loop** across public OSS repos and our own repos:

1. **Scout** active, AI-friendly, issue-responsive OSS repos.
2. **Scan** them with `overbuilt` (read-only) and **extract** structured signals, candidate patterns, and false-positive fixes.
3. **Shadow-test** every candidate rule or false-positive fix deterministically across a pinned corpus of real repos, with a **zero-false-positive gate**.
4. **Ratchet**: propose only verified, bounded outputs for human approval:
   - a new deterministic rule or false-positive fix PR for `rivendale/overbuilt`
   - a concrete, verified issue draft for one of our repos or an external OSS repo
   - a short, capped pattern card (and pruning of dead or noisy rules)

### Hard non-goals (Via Negativa)

- **Never** auto-post GitHub issues, comments, or PRs without explicit human approval. Dry-run and draft-only are the default.
- **Never** auto-rewrite prompts, skills, or rules without a deterministic shadow-test and human sign-off.
- **Never** put LLMs, network scraping, or API keys inside `overbuilt`. This repo wraps it.
- **No gate bloat:** at most 16 rules and 4 KB per scope, with the SHA-256 of the active ruleset available to pin per run. Adding past a cap requires pruning first. (Implemented in `ratchet.py`.)
- **No new runtime dependencies** without a stated reason. Python 3.12+ standard library first; use the authenticated `gh` CLI for GitHub reads.

---

## 2. What exists now

| Path | State |
|---|---|
| `src/overbuilt_ratchet/ratchet.py` | **Implemented.** `Registry` with `promote`/`prune` (both need `approved=True`), 16-rule and 4096-byte per-scope caps, deterministic `ruleset_hash()`, JSON load/save. |
| `src/overbuilt_ratchet/models.py` | **Implemented.** `CandidateRepo`, `Proposal`, `ShadowResult` (with `passes_gate`), `RuleCard`. |
| `src/overbuilt_ratchet/cli.py` | **Implemented** for `--version`, `--help`, `--dry-run`/`--no-dry-run`, and `ratchet status\|list\|promote\|prune`. Other stages exit 2 with "not implemented". |
| `src/overbuilt_ratchet/scout.py`, `runner.py`, `extract.py`, `shadow.py` | Stubs with the planned contract in each docstring. |
| `schemas/proposal.schema.json` | Proposal schema for `overbuilt_fp_fix`, `overbuilt_new_rule`, `repo_issue_draft`. |
| `evals/corpus.json` | Six pinned public repos with license, role, and train/heldout split. |
| `.github/workflows/ci.yml` | SHA-pinned Actions, `permissions: contents: read`, `timeout-minutes: 10`, `ruff check` + `pytest`. |

---

## 3. Pipeline

```text
[1. Scout] --> [2. Scan & Extract] --> [3. Shadow-Test] --> [4. Ratchet & Propose]
  GitHub API     overbuilt JSON +       candidate rule        human approves:
  health score   proposal-only pass     across corpus repos   - PR to overbuilt
  + AI config    (no write tools)       (0-FP gate required)  - issue draft
  + no-AI check                                               - prune stale rules
```

### Stage 1: `scout` (deterministic, GitHub API)
Pattern source: `costajohnt/oss-autopilot` (MIT).
- Input: code-search queries (repos containing `.mcp.json`, `AGENTS.md`, `CLAUDE.md`, `.claude/`) plus an exclusion list of already-scanned repos.
- Score each candidate deterministically on recent commits and stars (e.g. `>= 15` stars, active within 30 days), issues closed as completed in the last 30 days, replies to outside contributors, and median time to close.
- Policy check: scan `CONTRIBUTING.md`, `README.md`, and issue templates for anti-AI-issue policies and skip repos that forbid AI-assisted reports.
- Output: ranked `candidates.json`.

### Stage 2: `scan` and `extract`
- Shallow-clone shortlisted repos at their pinned SHA into an isolated temp dir and run `overbuilt audit --json` (graft an empty-tree base for full-repo audits when needed). Never run code from a scanned repo.
- Verify every finding against actual file lines, and dedupe against existing open and closed issues.
- Record positive posture (e.g. SHA-pinned Actions, digest-pinned images) for use in drafts.
- Proposal pass, strictly read-only: inspect `overbuilt` JSON, repo CI/security/agent configs, and recent fix commits. Emit `proposals.json` with exactly three kinds:
  1. `overbuilt_fp_fix`: a false positive seen on a real repo, with the exact reproduction path.
  2. `overbuilt_new_rule`: a deterministic static check worth adding to `overbuilt`, expressible without an LLM.
  3. `repo_issue_draft`: a concise, transparently AI-assisted draft citing exact lines and the repo's own posture, ending "Spotted with overbuilt", with no unsolicited PR offer. `status` is always `draft`.
- Record `source_license` on every proposal. AGPL sources are ideas only.

### Stage 3: `shadow-test` (deterministic gate)
- Run each proposed rule or fix read-only across `evals/corpus.json`.
- Count true positives, false positives, and regressions; measure runtime overhead; diff against the saved `overbuilt` baseline.
- Use the `heldout` split so proposals are not tuned only to the repos they came from.
- Promotion bar: `ShadowResult.passes_gate`, plus negligible runtime cost.

### Stage 4: `ratchet` (human approval and pruning)
- Render a compact Markdown plus JSON review summary for the owner.
- Nothing ships until approved. Approved `overbuilt` changes go through a branch and PR; approved drafts stay drafts until a human posts them.
- Pruning: track hit rate and dismissal rate per rule; flag rules that never fire for 90 days or draw repeated false positives.

---

## 4. Patterns worth borrowing (with license notes)

- **`costajohnt/oss-autopilot` (MIT):** repo responsiveness scoring, anti-AI policy detector, proposal-only learning pass with no persistence tools.
- **`curie-eng/curie` (Apache-2.0):** controlled learning: human acceptance gate, hard cap of 16 rules / 4 KB per scope, SHA-256 of the active rule set. Already implemented in `ratchet.py`; keep learned guidance separate from granted authority.
- **`manufosela/karajan-code` (AGPL-3.0, concepts only, do not copy code):** deterministic-first ordering; optional review verdict bound to the SHA-256 of the exact diff, so any later edit voids it. Avoid its gate sprawl.
- **`gtapps/hermitd` (MIT):** held-out eval split for checking proposal quality without overfitting.

---

## 5. MVP tasks for Gemini (in order)

1. **`scout`**: `overbuilt-ratchet scout --query ".mcp.json" --min-stars 15 --active-days 30` writes ranked `candidates.json` with anti-AI policy filtering. Read GitHub through `gh api`. Tests use recorded fixtures, no network in CI.
2. **`scan`**: `overbuilt-ratchet scan candidates.json --top 10` runs `overbuilt` in temp clones, verifies and dedupes findings, and writes verified findings plus posture JSON under `.ratchet/`.
3. **`shadow-test`**: `overbuilt-ratchet shadow-test --corpus evals/corpus.json` runs `overbuilt` across the pinned repos and diffs findings against a saved baseline, catching false positives and regressions before any `overbuilt` rule PR.
4. **`extract`**: defer until 1–3 work deterministically. Then add deterministic extraction first, and only then an optional model behind one read-only, schema-validated JSON interface.
5. **Review summary**: `ratchet` renders the Markdown plus JSON summary of promotable proposals, with pruning flags.

Each task is one PR with focused tests. Keep `ruff check`, `pytest`, and `overbuilt audit --strict` green.

## 6. Rules for the build

See [AGENTS.md](AGENTS.md): Via Negativa, deterministic first, zero-FP bar, human approval for every promotion and every external post, caps, SHA-pinned Actions, `timeout-minutes` on every job, no IPs/tokens/personal data, one PR per change, never push to `main`.
