package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/guttenbergovitz/angry-turnip/internal/types"
)

func TestText(t *testing.T) {
	// Setup sample data
	scannedAt := time.Date(2023, 1, 1, 12, 0, 0, 0, time.UTC)
	result := &types.ScanResult{
		ProjectPath:   "/tmp/test",
		ScannedAt:     scannedAt,
		LockFile:      "package-lock.json",
		Dependencies:  []types.Dependency{{Name: "test-dep", Version: "1.0.0"}},
		TotalVulns:    1,
		CriticalVulns: 1,
		HighVulns:     0,
		MediumVulns:   0,
		LowVulns:      0,
	}

	// Add a vulnerability
	result.Dependencies[0].Vulnerabilities = []types.Vulnerability{
		{
			ID:          "CVE-2023-1234",
			Severity:    types.Critical,
			Summary:     "Test Vulnerability",
			Description: "This is a test vulnerability description that is quite long and should be truncated if it exceeds the limit.",
		},
	}

	var buf bytes.Buffer
	err := Text(result, &buf)
	if err != nil {
		t.Fatalf("Text() error = %v", err)
	}

	output := buf.String()

	// Verify output contains key elements
	expectedStrings := []string{
		"Project: /tmp/test",
		"Lock file: package-lock.json",
		"CRITICAL (1)",
		"test-dep@1.0.0",
		"CVE: CVE-2023-1234",
		"Summary: Test Vulnerability",
	}

	for _, s := range expectedStrings {
		if !strings.Contains(output, s) {
			t.Errorf("Text() output missing %q", s)
		}
	}
}

func TestTruncateText(t *testing.T) {
	tests := []struct {
		input    string
		maxLen   int
		expected string
	}{
		{"short", 10, "short"},
		{"exactlength", 11, "exactlength"},
		{"toolongtext", 5, "toolo…"},
	}

	for _, tt := range tests {
		got := truncateText(tt.input, tt.maxLen)
		if got != tt.expected {
			t.Errorf("truncateText(%q, %d) = %q; want %q", tt.input, tt.maxLen, got, tt.expected)
		}
	}
}

func TestClassifyExploitType(t *testing.T) {
	cases := []struct {
		summary string
		want    ExploitType
	}{
		{"Remote code execution in template parser", ExploitRCE},
		{"SQL injection in query builder", ExploitInjection},
		{"Authentication bypass via forged token", ExploitAuthBypass},
		{"Regular expression denial of service (ReDoS)", ExploitDoS},
		{"Path traversal and sensitive data exposure", ExploitDataLeak},
		{"Prototype pollution in deep merge", ExploitLogicError},
		{"Memory alignment issue", ExploitOther},
	}

	for _, tc := range cases {
		got := ClassifyExploitType(types.Vulnerability{Summary: tc.summary})
		if got != tc.want {
			t.Errorf("ClassifyExploitType(%q) = %s, want %s", tc.summary, got, tc.want)
		}
	}
}

func TestFilterByLevel(t *testing.T) {
	base := &types.ScanResult{
		ProjectPath: "/tmp/proj",
		LockFile:    "go.mod",
		Dependencies: []types.Dependency{
			{
				Name:    "pkg-a",
				Version: "1.0.0",
				Vulnerabilities: []types.Vulnerability{
					{ID: "V-CRIT", Severity: types.Critical},
					{ID: "V-LOW", Severity: types.Low},
				},
			},
			{
				Name:    "pkg-b",
				Version: "2.0.0",
				Vulnerabilities: []types.Vulnerability{
					{ID: "V-MED", Severity: types.Medium},
					{ID: "V-HIGH", Severity: types.High},
				},
			},
		},
		TotalVulns:    4,
		CriticalVulns: 1,
		HighVulns:     1,
		MediumVulns:   1,
		LowVulns:      1,
	}

	// Invalid filter returns original unmodified
	if got := FilterByLevel(base, "not-a-level"); got != base {
		t.Fatalf("expected invalid filter to return original ScanResult")
	}

	highOnly := FilterByLevel(base, "high")
	if highOnly.TotalVulns != 2 || highOnly.CriticalVulns != 1 || highOnly.HighVulns != 1 || highOnly.MediumVulns != 0 || highOnly.LowVulns != 0 {
		t.Fatalf("unexpected counts for high filter: %+v", highOnly)
	}
	if len(highOnly.Dependencies) != 2 {
		t.Fatalf("expected 2 dependencies retained, got %d", len(highOnly.Dependencies))
	}
}

func TestTableAndSecurityWithVerdict(t *testing.T) {
	scannedAt := time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC)

	// 1. Clean scan + incomplete scan branches for Table
	var cleanBuf bytes.Buffer
	if err := Table(&types.ScanResult{}, &cleanBuf); err != nil {
		t.Fatalf("Table clean error: %v", err)
	}
	if !strings.Contains(cleanBuf.String(), "No vulnerabilities found") {
		t.Errorf("expected clean table message, got: %s", cleanBuf.String())
	}

	var incBuf bytes.Buffer
	incResult := &types.ScanResult{
		Coverage: types.ScanCoverage{TotalPackages: 5, FailedPackages: 2},
	}
	if err := Table(incResult, &incBuf); err != nil {
		t.Fatalf("Table incomplete error: %v", err)
	}
	if !strings.Contains(incBuf.String(), "Incomplete scan") {
		t.Errorf("expected incomplete scan warning, got: %s", incBuf.String())
	}

	// 2. Full populated result across severities, critical layers, and fixed versions
	full := &types.ScanResult{
		ProjectPath: "/app",
		ScannedAt:   scannedAt,
		LockFile:    "package-lock.json",
		Coverage:    types.ScanCoverage{TotalPackages: 4, ScannedPackages: 3, FailedPackages: 1},
		Dependencies: []types.Dependency{
			{
				Name:    "express-jwt-auth",
				Version: "1.0.0",
				Type:    types.Production,
				Vulnerabilities: []types.Vulnerability{
					{
						ID:            "GHSA-1111",
						CVEID:         "CVE-2026-0001",
						Severity:      types.Critical,
						CVSSScore:     9.8,
						CVSSVector:    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
						Summary:       "Remote code execution in authentication middleware",
						FixedVersions: []string{"1.0.1", "2.0.0"},
						References:    []string{"https://example.com/1", "https://example.com/2"},
						RiskScore:     95,
					},
					{
						ID:        "CVE-2026-0002",
						Severity:  types.High,
						CVSSScore: 8.1,
						Summary:   "SQL injection in session store",
						RiskScore: 80,
					},
					{
						ID:        "CVE-2026-0003",
						Severity:  types.Medium,
						CVSSScore: 5.5,
						Summary:   "Denial of service in yaml parser",
					},
				},
			},
			{
				Name:    "ejs-template-dev",
				Version: "0.2.0",
				Type:    types.Development,
				Vulnerabilities: []types.Vulnerability{
					{
						ID:          "CVE-2026-0004",
						Severity:    types.Low,
						CVSSScore:   3.1,
						Summary:     "Information disclosure in local file path",
						Description: strings.Repeat("Long description text ", 15),
					},
					{
						ID:       "CVE-2026-0005",
						Severity: types.Unknown,
					},
				},
			},
		},
		TotalVulns:    5,
		CriticalVulns: 1,
		HighVulns:     1,
		MediumVulns:   1,
		LowVulns:      1,
		UnknownVulns:  1,
	}

	verdict := &GateVerdict{
		Decision: "BLOCK",
		Reasons:  []string{"1 finding(s) triggered policy BLOCK rules"},
	}

	var tableBuf bytes.Buffer
	if err := TableWithVerdict(full, verdict, &tableBuf); err != nil {
		t.Fatalf("TableWithVerdict error: %v", err)
	}
	tableOut := tableBuf.String()
	for _, want := range []string{"CVE-2026-0001", "1.0.1,", "ejs-template-dev@0.2.0 (dev)", "BLOCK", "1 finding(s) triggered policy BLOCK rules"} {
		if !strings.Contains(tableOut, want) {
			t.Errorf("TableWithVerdict output missing %q\nOutput:\n%s", want, tableOut)
		}
	}

	var secBuf bytes.Buffer
	if err := SecurityWithVerdict(full, verdict, &secBuf); err != nil {
		t.Fatalf("SecurityWithVerdict error: %v", err)
	}
	secOut := secBuf.String()
	for _, want := range []string{
		"SECURITY VULNERABILITY REPORT",
		"1.0.1, 2.0.0",
		"Hot Dependency Clusters",
		"Authentication Layer",
		"RELEASE GATE RECOMMENDATION",
		"1 finding(s) triggered policy BLOCK rules",
	} {
		if !strings.Contains(secOut, want) {
			t.Errorf("SecurityWithVerdict output missing %q", want)
		}
	}

	var filteredBuf bytes.Buffer
	if err := TableWithVerdict(&types.ScanResult{}, verdict, &filteredBuf); err != nil {
		t.Fatalf("TableWithVerdict(empty) error: %v", err)
	}
	filteredOut := filteredBuf.String()
	if !strings.Contains(filteredOut, "BLOCK") {
		t.Errorf("expected verdict banner on empty table, got:\n%s", filteredOut)
	}
	if strings.Contains(filteredOut, "No vulnerabilities found") {
		t.Errorf("expected verdict-aware table not to collapse to 'No vulnerabilities found', got:\n%s", filteredOut)
	}

	// Also exercise Text() across HIGH, MEDIUM, LOW, and fallback determineReleaseGate branches
	var textBuf bytes.Buffer
	if err := Text(full, &textBuf); err != nil {
		t.Fatalf("Text(full) error: %v", err)
	}
	if !strings.Contains(textBuf.String(), "HIGH (1)") || !strings.Contains(textBuf.String(), "MEDIUM (1)") || !strings.Contains(textBuf.String(), "LOW (1)") {
		t.Errorf("Text(full) missing severity sections")
	}

	// Fallback determineReleaseGate branches (REVIEW & ALLOW)
	medOnly := FilterByLevel(full, "medium")
	medOnly.CriticalVulns = 0
	var fallbackBuf bytes.Buffer
	if err := Security(medOnly, &fallbackBuf); err != nil {
		t.Fatalf("Security(medOnly) error: %v", err)
	}
}
