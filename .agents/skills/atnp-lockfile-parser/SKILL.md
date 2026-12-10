---
name: atnp-lockfile-parser
description: >
  Use when adding, modifying, or debugging lockfile or manifest parsers in
  internal/lockfile (`npm`, `pnpm`, `yarn`, `uv.lock`, `poetry.lock`, `Pipfile.lock`,
  `requirements.txt`, `Cargo.lock`, `composer.lock`, `go.mod`, `pom.xml`, `gradle.lockfile`)
  or verifying parser accuracy against benchmarks/reference/ fixtures.
---

# atnp-lockfile-parser

Workflow and invariants for lockfile/manifest parsing (`internal/lockfile`).

## Invariants

1. **Deterministic Graph Construction**:
   - Never rely on Go map iteration order when building dependency edges. Sort candidate package versions before resolving edges (`buildPythonGraph`, `ParseCargoLockGraph`).
2. **Explicit Resolution Completeness (`ResolutionEvidence`)**:
   - Separate `InputKind` (`lockfile` vs `manifest`) from `ResolutionCompleteness` (`complete`, `partial`, `ambiguous`).
   - Record missing exact pins (`missing_exact_dependency`) and zero-match constraints (`constraint_unsatisfied`) in `graph.Unresolved` (`StatusUnsupported`). Never fabricate edges to an incompatible version.
   - When multiple candidate versions satisfy a constraint or remain unversioned (`Cargo.lock`, `uv.lock`, `poetry.lock` marker arrays), record `AmbiguousDependency` with the candidate list and keep candidates unpromoted (`Direct: false`).
3. **Scope & Dev vs. Prod Classification**:
   - Set `ResolutionScope` accurately (`full-lockfile`, `go-mod-manifest`, `partial-pom`, `flat-manifest`).
   - Go `// indirect` modules in `go.mod` are `Production` transitive dependencies (`Direct: false`), never `Development`.
   - Local filesystem `replace` directives in `go.mod` without an upstream version and unpinned specs in `requirements.txt` (`>=`, `~=`, bare names) must be recorded in `Unresolved` (`StatusUnsupported`).
   - Maven `pom.xml` parent resolution (`parsePomXmlWithAncestors`, up to 5 levels) must verify parent `<version>` matches before inheriting `<properties>` or `<dependencyManagement>`.

## Verification Checklist

Run via `rtk`:

```bash
rtk go test -race ./internal/lockfile/...
rtk go test -race ./benchmarks/reference/...
```

- Every parser change requires unit tests in `internal/lockfile/parse_<ecosystem>_test.go` covering:
  - Direct vs. transitive (`Direct`, `Depth`, `DependsOn` edges)
  - Production vs. development (`--skip-devdeps` behaviour)
  - Unresolved or ambiguous constraints (`graph.Unresolved`, `graph.Ambiguous`)
- Update `CHANGELOG.md` under `## [Unreleased]` and relevant docs in `documentation/` when format support or resolution semantics change.
