---
name: atnp-policy-evidence
description: >
  Use when modifying evidence validation, policy evaluation, baseline delta,
  threat intelligence enrichment (CISA KEV, FIRST EPSS), CVSS scoring priority,
  or SARIF 2.1.0 / SBOM exports in internal/policy, internal/scan, internal/sbom,
  or internal/report.
---

# atnp-policy-evidence

Invariants for the Evidence vs. Policy boundary (`ADR-009`, `ADR-013`, `ADR-014`).

## Boundary Rules

1. **Strict Separation (`ADR-013`)**:
   - Upstream clients (`internal/osv`, `internal/nvd`, `internal/github`, `internal/kev`, `internal/epss`) and scanners collect **evidence** only.
   - `internal/policy` owns `ALLOW` / `REVIEW` / `BLOCK` decisions, baseline delta (`New`, `Existing`, `Resolved`, `NotObserved`), and `EvidenceState` (`COMPLETE`, `PARTIAL`, `UNVERIFIED`, `INVALID`).
   - TUI (`internal/ui`), reports (`internal/report`), and exporters (`internal/export`, `internal/sbom`) render `policy.EvaluationResult` — never compute ad-hoc policy verdicts.
2. **Evidence Completeness & Fail-Closed Defaults**:
   - `ValidateEvidence` checks `scanned + failed + skipped + unsupported == total`, rejects duplicate component PURLs, and returns `EvidenceUnverified` when `ScannedPackages == 0`.
   - `UNVERIFIED` or `INVALID` evidence forces `DecisionBlock` (exit code `2`).
   - Unresolved/ambiguous graphs trigger `on_resolution_incomplete` (default: `DecisionReview`).
   - Missing or failed KEV/EPSS lookups when a rule requires threat intel trigger `on_threat_intel_unavailable` (default: `DecisionReview`). Never treat failed lookup as negative proof.
3. **Deduplication & Provenance**:
   - `BuildFindings` uses union-find connected-component merging per PURL across `CVE-*` and `GHSA-*` aliases — permutation-invariant.
   - CVSS priority: `NVD > GHSA > OSV > derived`. Never default missing severity to `Medium`; preserve `types.Unknown`.
   - Preserve `SourceEvidence`, `EffectiveScoreReason`, and EPSS `model_date` (`epss_date`).
4. **Baseline Delta & SARIF**:
   - Missing findings from failed/skipped/unsupported packages classify as `NotObserved`, never `Resolved`.
   - Incompatible `ConfigFingerprint` rejects delta comparison (all findings evaluated as new) and escalates decision to at least `DecisionReview`.
   - `policy.WriteSARIF` uses `ATNP-*` diagnostic rules (`driver.name: "Angry Turnip"`) so incomplete or invalid evidence is visible in GitHub Code Scanning even when vulnerability count is zero.

## Verification Checklist

```bash
rtk go test -race ./internal/policy/... ./internal/scan/... ./internal/sbom/...
rtk go test -race ./benchmarks/reference/...
```
