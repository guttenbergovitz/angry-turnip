package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guttenbergovitz/angry-turnip/internal/lockfile"
	"github.com/guttenbergovitz/angry-turnip/internal/policy"
	"github.com/guttenbergovitz/angry-turnip/internal/report"
	"github.com/guttenbergovitz/angry-turnip/internal/types"
)

func TestEvaluateCIGateFailOnScanErrorAndUnsupported(t *testing.T) {
	failedResult := &types.ScanResult{
		Coverage: types.ScanCoverage{
			TotalPackages:   2,
			ScannedPackages: 1,
			FailedPackages:  1,
		},
		Dependencies: []types.Dependency{
			{Name: "a", Version: "1.0.0", ScanStatus: types.StatusScanned},
			{Name: "b", Version: "1.0.0", ScanStatus: types.StatusFailed},
		},
	}

	outcome := EvaluateCIGate(failedResult, CIGateOptions{
		MinSeverity:       types.High,
		FailOnScanError:   true,
		FailOnUnsupported: true,
	})
	if outcome.ExitCode != 2 {
		t.Errorf("ExitCode = %d, want 2 when FailOnScanError=true and FailedPackages=1", outcome.ExitCode)
	}
	if outcome.Evaluation.EvidenceState != policy.EvidencePartial {
		t.Errorf("EvidenceState = %q, want %q", outcome.Evaluation.EvidenceState, policy.EvidencePartial)
	}

	// UnsupportedPackages > 0 must also fail by default.
	unsupportedResult := &types.ScanResult{
		Coverage: types.ScanCoverage{
			TotalPackages:       2,
			ScannedPackages:     1,
			UnsupportedPackages: 1,
		},
		Dependencies: []types.Dependency{
			{Name: "a", Version: "1.0.0", ScanStatus: types.StatusScanned},
			{Name: "b", Version: "", ScanStatus: types.StatusUnsupported},
		},
	}
	unsupportedOutcome := EvaluateCIGate(unsupportedResult, CIGateOptions{
		MinSeverity:       types.High,
		FailOnScanError:   true,
		FailOnUnsupported: true,
	})
	if unsupportedOutcome.ExitCode != 2 {
		t.Errorf("ExitCode = %d, want 2 when FailOnUnsupported=true and UnsupportedPackages=1", unsupportedOutcome.ExitCode)
	}

	// Unverified empty scan must return exit code 2 (never silently pass).
	unverifiedOutcome := EvaluateCIGate(&types.ScanResult{}, CIGateOptions{
		MinSeverity:       types.High,
		FailOnScanError:   true,
		FailOnUnsupported: true,
	})
	if unverifiedOutcome.ExitCode != 2 {
		t.Errorf("ExitCode = %d, want 2 for UNVERIFIED scan", unverifiedOutcome.ExitCode)
	}

	// Explicit opt-out allows gate to pass if no threshold violations occurred.
	outcomeOptOut := EvaluateCIGate(failedResult, CIGateOptions{
		MinSeverity:       types.High,
		FailOnScanError:   false,
		FailOnUnsupported: false,
	})
	if outcomeOptOut.ExitCode != 0 {
		t.Errorf("ExitCode = %d, want 0 when both opt-outs disabled and no vulns", outcomeOptOut.ExitCode)
	}
}

func TestEvaluateCIGateSeverityAndCVSSThresholds(t *testing.T) {
	result := &types.ScanResult{
		Coverage: types.ScanCoverage{
			TotalPackages:   1,
			ScannedPackages: 1,
		},
		Dependencies: []types.Dependency{
			{
				Name:       "express",
				Version:    "4.18.0",
				Ecosystem:  types.EcosystemNPM,
				ScanStatus: types.StatusScanned,
				Vulnerabilities: []types.Vulnerability{
					{ID: "CVE-2024-0001", Severity: types.High, CVSSScore: 7.5},
					{ID: "CVE-2024-0002", Severity: types.Low, CVSSScore: 2.5},
				},
			},
		},
	}

	outcome := EvaluateCIGate(result, CIGateOptions{
		MinSeverity:       types.High,
		FailOnCVSS:        8.0,
		FailOnScanError:   true,
		FailOnUnsupported: true,
	})
	if outcome.ExitCode != 1 {
		t.Errorf("ExitCode = %d, want 1", outcome.ExitCode)
	}
	if outcome.SeverityViolations != 1 {
		t.Errorf("SeverityViolations = %d, want 1", outcome.SeverityViolations)
	}
	if outcome.CVSSViolations != 0 {
		t.Errorf("CVSSViolations = %d, want 0", outcome.CVSSViolations)
	}
}

func TestValidateCachedResult(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)

	fresh := &types.ScanResult{
		LockFile:     "go.mod",
		LockFileHash: "sha256-good",
		ScannedAt:    now.Add(-2 * time.Hour),
	}

	if err := validateCachedResult(fresh, "go.mod", "sha256-good", 24*time.Hour, now); err != nil {
		t.Errorf("expected valid fresh cache, got error: %v", err)
	}

	if err := validateCachedResult(fresh, "go.mod", "sha256-changed", 24*time.Hour, now); err == nil {
		t.Error("expected error when lock file hash changed")
	}

	if err := validateCachedResult(fresh, "package-lock.json", "sha256-good", 24*time.Hour, now); err == nil {
		t.Error("expected error when lock file name changed")
	}

	expired := &types.ScanResult{
		LockFile:     "go.mod",
		LockFileHash: "sha256-good",
		ScannedAt:    now.Add(-48 * time.Hour),
	}
	if err := validateCachedResult(expired, "go.mod", "sha256-good", 24*time.Hour, now); err == nil {
		t.Error("expected error when cache age exceeds maxAge")
	}
}

func TestReportBaselineAndCIWithCachedProject(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "go.mod")
	if err := os.WriteFile(lockPath, []byte("module example.com/test\n\ngo 1.27\n"), 0644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	lockHash, err := lockfile.HashFile(lockPath)
	if err != nil {
		t.Fatalf("hash go.mod: %v", err)
	}

	result := &types.ScanResult{
		Version:      1,
		ProjectPath:  dir,
		ScannedAt:    time.Now().UTC(),
		LockFile:     "go.mod",
		LockFileHash: lockHash,
		Coverage: types.ScanCoverage{
			ResolutionScope: "go-mod-manifest",
			TotalPackages:   1,
			ScannedPackages: 1,
		},
		Resolution: types.ResolutionEvidence{
			InputKind:    types.InputKindManifest,
			Completeness: types.ResolutionComplete,
		},
		Dependencies: []types.Dependency{
			{
				Name:       "golang.org/x/net",
				Version:    "v0.17.0",
				Ecosystem:  types.EcosystemGo,
				Type:       types.Production,
				Direct:     true,
				ScanStatus: types.StatusScanned,
				Vulnerabilities: []types.Vulnerability{
					{
						ID:        "GO-2023-2102",
						CVEID:     "CVE-2023-44487",
						Severity:  types.Medium,
						CVSSScore: 5.3,
						Summary:   "HTTP/2 rapid reset",
					},
				},
			},
		},
		TotalVulns:  1,
		MediumVulns: 1,
	}

	cachePath := filepath.Join(dir, ".atnp.cache")
	if err := lockfile.SaveCache(cachePath, result); err != nil {
		t.Fatalf("SaveCache: %v", err)
	}

	// 1. Test Report with flags after positional argument across formats
	for _, fmtName := range []string{"table", "text", "security", "csv", "markdown", "json", "cyclonedx", "spdx"} {
		outPath := filepath.Join(dir, "out."+fmtName)
		if err := Report([]string{dir, "--format", fmtName, "--filter", "low", "--export", outPath}); err != nil {
			t.Fatalf("Report(%s) error: %v", fmtName, err)
		}
		data, err := os.ReadFile(outPath)
		if err != nil || len(data) == 0 {
			t.Fatalf("Report(%s) wrote empty file: %v", fmtName, err)
		}
	}

	if err := Report([]string{dir, "--format", "bogus"}); err == nil {
		t.Error("expected error for unknown report format")
	}

	// 2. Test Baseline creation with flags after positional argument
	baselinePath := filepath.Join(dir, "custom.baseline.json")
	if err := Baseline([]string{dir, "--output", baselinePath}); err != nil {
		t.Fatalf("Baseline error: %v", err)
	}
	if _, err := os.Stat(baselinePath); err != nil {
		t.Fatalf("expected baseline file at %s: %v", baselinePath, err)
	}

	// 3. Test CI with --use-cache and --baseline across formats
	for _, fmtName := range []string{"text", "json", "csv", "markdown"} {
		err := CI([]string{dir, "--use-cache", "--fail-on", "high", "--baseline", baselinePath, "--format", fmtName})
		if err != nil {
			t.Fatalf("CI(--use-cache --format %s) error: %v", fmtName, err)
		}
	}

	// CI should fail with ExitError{Code: 1} when --fail-on medium is set
	err = CI([]string{dir, "--use-cache", "--fail-on", "medium"})
	if err == nil {
		t.Fatal("expected CI to fail when --fail-on medium matches medium finding")
	}
	exitErr, ok := err.(*ExitError)
	if !ok || exitErr.Code != 1 {
		t.Fatalf("expected ExitError with code 1, got %T (%v)", err, err)
	}
	if exitErr.Error() == "" {
		t.Error("expected non-empty ExitError.Error()")
	}

	// 4. Test handleScanResult for all output formats and policy BLOCK (e.g. secret detected)
	clean := &types.ScanResult{
		LockFile: "go.mod",
		Coverage: types.ScanCoverage{TotalPackages: 1, ScannedPackages: 1},
		Dependencies: []types.Dependency{
			{Name: "pkg", Version: "1.0.0", Ecosystem: types.EcosystemGo, ScanStatus: types.StatusScanned},
		},
	}
	for _, fmtName := range []string{"", "json", "csv", "markdown", "cyclonedx", "spdx", "sarif"} {
		if err := handleScanResult(clean, nil, fmtName, nil); err != nil {
			t.Fatalf("handleScanResult(%q) error: %v", fmtName, err)
		}
	}
	if err := handleScanResult(clean, nil, "unknown-fmt", nil); err == nil {
		t.Error("expected error for unknown scan output format")
	}
	secretResult := &types.ScanResult{
		LockFile:    "go.mod",
		Coverage:    types.ScanCoverage{TotalPackages: 1, ScannedPackages: 1},
		SecretCount: 1,
		Dependencies: []types.Dependency{
			{Name: "pkg", Version: "1.0.0", Ecosystem: types.EcosystemGo, ScanStatus: types.StatusScanned},
		},
	}
	if err := handleScanResult(secretResult, nil, "", nil); err == nil {
		t.Error("expected handleScanResult to return ExitError{Code: 1} when policy decision is BLOCK due to SecretCount > 0")
	} else {
		exitErr, ok := err.(*ExitError)
		if !ok || exitErr.Code != 1 {
			t.Fatalf("expected ExitError with code 1, got %T (%v)", err, err)
		}
		if !strings.Contains(strings.ToLower(exitErr.Message), "secret") {
			t.Errorf("expected exit message to mention secrets, got %q", exitErr.Message)
		}
	}

	legacyEval := policy.EvaluationResult{OverallDecision: policy.DecisionAllow, EvidenceState: policy.EvidenceComplete}
	legacyResult := &types.ScanResult{
		LockFile: "go.mod",
		Coverage: types.ScanCoverage{TotalPackages: 1, ScannedPackages: 1},
		Dependencies: []types.Dependency{
			{
				Name:       "pkg",
				Version:    "1.0.0",
				Ecosystem:  types.EcosystemGo,
				ScanStatus: types.StatusScanned,
			},
		},
		HighVulns: 1,
	}
	if err := handleScanResult(legacyResult, &legacyEval, "", nil); err == nil {
		t.Fatal("expected legacy high finding to return ExitError{Code: 1}")
	} else {
		exitErr, ok := err.(*ExitError)
		if !ok || exitErr.Code != 1 {
			t.Fatalf("expected ExitError with code 1, got %T (%v)", err, err)
		}
		if !strings.Contains(exitErr.Message, "legacy threshold") || !strings.Contains(exitErr.Message, "ALLOW") {
			t.Errorf("expected legacy threshold reason with ALLOW policy, got %q", exitErr.Message)
		}
	}

	reportResult := &types.ScanResult{
		LockFile: "go.mod",
		Coverage: types.ScanCoverage{TotalPackages: 1, ScannedPackages: 1},
		Dependencies: []types.Dependency{
			{
				Name:       "pkg",
				Version:    "1.0.0",
				Ecosystem:  types.EcosystemGo,
				Type:       types.Production,
				ScanStatus: types.StatusScanned,
				Vulnerabilities: []types.Vulnerability{
					{ID: "CVE-2026-0001", CVEID: "CVE-2026-0001", Severity: types.Low, KnownExploited: true},
				},
			},
		},
		TotalVulns: 1,
		LowVulns:   1,
	}
	fullVerdict := buildGateVerdict(reportResult)
	filtered := report.FilterByLevel(reportResult, "critical")
	if fullVerdict.Decision != string(policy.DecisionBlock) {
		t.Fatalf("full verdict = %q, want BLOCK", fullVerdict.Decision)
	}
	if filtered.TotalVulns != 0 || len(filtered.Dependencies) != 0 {
		t.Fatalf("filtered result = %+v, want empty visible findings", filtered)
	}
	var verdictBuf strings.Builder
	if err := report.TableWithVerdict(filtered, fullVerdict, &verdictBuf); err != nil {
		t.Fatalf("TableWithVerdict(filtered) error: %v", err)
	}
	verdictOut := verdictBuf.String()
	if !strings.Contains(verdictOut, "BLOCK") || strings.Contains(verdictOut, "No vulnerabilities found") {
		t.Fatalf("expected verdict-aware table output, got:\n%s", verdictOut)
	}

	// 5. Test Scan flag validation errors
	if err := Scan([]string{}); err == nil || !strings.Contains(err.Error(), "missing project path") {
		t.Errorf("expected missing project path error, got: %v", err)
	}
	if err := Scan([]string{dir, "--scope", "invalid"}); err == nil {
		t.Error("expected invalid --scope error")
	}
	if err := Scan([]string{dir, "--progress", "invalid"}); err == nil {
		t.Error("expected invalid --progress error")
	}
}
