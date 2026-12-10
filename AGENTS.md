# Agent Instructions — Angry Turnip (`atnp`)

## Operating Modes & Token Efficiency

- **Caveman (`caveman`)**: Default communication mode (`full`). Terse, high-signal responses; keep technical terms, code, CLI flags, and commit types exact; drop filler. Normal prose for code comments, commit messages, ADRs, `CHANGELOG.md`, and docs.
- **Ponytail (`ponytail`)**: Default engineering mode (`full`). Enforce the YAGNI ladder: stdlib first, zero unrequested abstractions, shortest working diff. Mark deliberate shortcuts with `// ponytail: <ceiling>, <upgrade trigger>`.
- **Rust Token Killer (`rtk`)**: Prefix shell commands with `rtk` (`rtk go test`, `rtk git status`, `rtk git diff`, `rtk grep`, `rtk ls`) to filter and compress command output before it enters context.

## Build & Verification

Run the verification suite via `rtk` and `task` (`Taskfile.yml`):

```bash
rtk go test -race ./...      # Full test suite with race detector (required before handoff)
rtk go vet ./...             # Static analysis (or: task lint)
task build                   # Build ./atnp with ldflags version injection
task fmt                     # Format Go source
./atnp scan test-project     # Smoke-test multi-ecosystem scanning against local fixtures
```

## GitFlow, Semantic Commits & Documentation Hygiene

- **GitFlow Branching**:
  - `main`: production releases only (tagged `vX.Y.Z`).
  - `develop`: integration branch for ongoing work.
  - `feature/<name>`, `fix/<name>`, `chore/<name>`: branch off `develop` and merge back into `develop`.
  - `release/vX.Y.Z` & `hotfix/<name>`: release preparation and critical production fixes.
- **Semantic Commits (Conventional Commits)**:
  - Format: `<type>(<scope>): <imperative summary>` (e.g., `feat(osv): batch queries via /v1/querybatch`, `fix(lockfile): disambiguate pnpm peer deps`, `docs(adr): record ADR-015`).
  - Allowed types: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `ci`, `build`, `chore`.
- **Changelog & Documentation Sync**:
  - Update `CHANGELOG.md` under `## [Unreleased]` (`Added`, `Changed`, `Fixed`, `Removed`) with every user-visible or architectural change. Keep release comparison links at the bottom of `CHANGELOG.md` pointed at `github.com/guttenbergovitz/angry-turnip`.
  - Keep `README.md`, `documentation/user-guide/`, `documentation/architecture/`, and `documentation/adr/` synchronized with CLI flags, TUI keybindings, supported ecosystems, and policy rules in the same branch/change.

## Architecture & Invariants

- **Internal-by-default (`ADR-006`)**: All packages live under `internal/`. Keep application logic private; never introduce a public `pkg/` directory.
- **Stdlib-first dependencies (`ADR-001`)**: Adding a new external dependency to `go.mod` requires an ADR in `documentation/adr/`.
- **Evidence vs. Policy separation (`ADR-013`)**:
  - Upstream clients (`internal/osv`, `internal/nvd`, `internal/github`, `internal/kev`, `internal/epss`) and scanners (`internal/scan`, `internal/lockfile`, `internal/secrets`, `internal/container`, `internal/license`) collect **evidence**.
  - `internal/policy` owns all `ALLOW` / `REVIEW` / `BLOCK` decisions, baseline delta (`Resolved` vs `NotObserved`), and evidence completeness validation (`COMPLETE`, `PARTIAL`, `UNVERIFIED`, `INVALID`).
  - UI/TUI (`internal/ui`) and formatters (`internal/report`, `internal/export`, `internal/sbom`) render decisions; they must never compute ad-hoc security gate verdicts.
- **Explicit scan coverage**: Never disguise failed API lookups, unpinned ranges (`requirements.txt`), or unresolved Maven BOMs/parents as zero vulnerabilities. Record them explicitly in `Coverage` (`Scanned`, `Failed`, `Skipped`, `Unsupported`).
- **Vigil → Angry Turnip compatibility (`ADR-014`)**:
  - Canonical binary is `cmd/atnp` (`atnp`); keep `cmd/vigil` compiling as a thin backwards-compatibility wrapper.
  - Cache resolution (`internal/lockfile/cache.go`) writes `.atnp.cache` and falls back to reading `.vigil.cache` when `.atnp.cache` is absent.
  - Worker pool concurrency (`internal/scan`) reads `ATNP_WORKERS` first and falls back to `VIGIL_WORKERS`.

## Project Skills & Context Pointers

- **Project skills (`.agents/skills/`)**:
  - `atnp-lockfile-parser`: Lockfile/manifest graph parsing, deterministic multi-version resolution, `ResolutionEvidence`, and `benchmarks/reference/` verification.
  - `atnp-policy-evidence`: `EvidenceState`, `policy.Evaluate`, union-find advisory deduplication, KEV/EPSS enrichment provenance, baseline scope comparability, and SARIF 2.1.0 / SBOM rules.
  - `atnp-tui-dev`: Bubble Tea TUI layout, pure `View()`, per-secret reveal, decision-first triage, and non-TTY safety.
  - `ponytail`, `ponytail-review`, `ponytail-audit`, `ponytail-debt`: YAGNI enforcement and complexity pruning.
  - `caveman`: Token-compressed communication mode.
  - `beads`: Durable issue tracking via `bd`.
- **Architecture & ADRs**: Read `documentation/adr/` (`001`–`014`) before altering cache formats, CVSS enrichment priority (`NVD > GHSA > OSV > derived`), TUI layout (`ADR-011`, `ADR-012`), SBOM generation (`ADR-009`), or policy/SARIF rules (`ADR-013`).
- **CLI contracts & exit codes**: Check `cmd/atnp/main.go` and `internal/cli/` (`0` = pass, `1` = policy block / vulnerabilities found, `2` = CLI/runtime/incomplete-scan error).

## Non-Interactive Shell Commands

Use non-interactive flags (`cp -f`, `mv -f`, `rm -f`, `rm -rf`) to prevent shell aliases from hanging on confirmation prompts.

<!-- BEGIN BEADS INTEGRATION v:1 profile:minimal hash:46cd31e7 -->
## Beads Issue Tracker

This project uses **bd (beads)** for issue tracking. Run `bd prime` to see full workflow context and commands.

### Quick Reference

```bash
bd ready                # Find available work
bd show <id>            # View issue details
bd create "title" -t task -p 2  # Create new issue
bd update <id> --claim  # Claim work atomically
bd close <id>           # Complete work
bd dolt push            # Sync beads data to remote (when authorized)
```

### Rules

- Use `bd` for ALL task tracking — do NOT use TodoWrite, TaskCreate, or markdown TODO lists
- Run `bd prime` for detailed command reference and session close protocol
- Use `bd remember` for persistent knowledge — do NOT use MEMORY.md files

**Architecture in one line:** issues live in a local Dolt DB (`.beads/dolt/`); sync uses `refs/dolt/data` on your git remote; `.beads/issues.jsonl` is a passive export. See https://github.com/gastownhall/beads/blob/main/docs/core-concepts/sync-concepts.md for details and anti-patterns.

## Agent Context Profiles

The managed Beads block is task-tracking guidance, not permission to override repository, user, or orchestrator instructions.

- **Conservative (default)**: Use `bd` for task tracking. Do not run git commits, git pushes, or Dolt remote sync unless explicitly asked. At handoff, report changed files, validation, and suggested next commands.
- **Minimal**: Keep tool instruction files as pointers to `bd prime`; use the same conservative git policy unless active instructions say otherwise.
- **Team-maintainer**: Only when the repository explicitly opts in, agents may close beads, run quality gates, commit, and push as part of session close. A current "do not commit" or "do not push" instruction still wins.

## Session Completion

This protocol applies when ending a Beads implementation workflow. It is subordinate to explicit user, repository, and orchestrator instructions.

1. **File issues for remaining work** - Create beads for anything that needs follow-up
2. **Run quality gates** (if code changed) - `rtk go test -race ./...` and `rtk go vet ./...`
3. **Update issue status** - Close finished work, update in-progress items
4. **Handle git/sync by active profile**:
   ```bash
   # Conservative/minimal/default: report status and proposed commands; wait for approval.
   rtk git status

   # Team-maintainer opt-in only, unless current instructions forbid it:
   rtk git pull --rebase
   bd dolt push
   rtk git push
   rtk git status
   ```
5. **Hand off** - Summarize changes, validation, issue status, and any blocked sync/commit/push step

**Critical rules:**
- Explicit user or orchestrator instructions override this Beads block.
- Do not commit or push without clear authority from the active profile or the current user request.
- If a required sync or push is blocked, stop and report the exact command and error.
<!-- END BEADS INTEGRATION -->
