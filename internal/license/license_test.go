package license

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/guttenbergovitz/angry-turnip/internal/types"
)

// TestClassifyLicense verifies license classification into Permissive vs Copyleft.
func TestClassifyLicense(t *testing.T) {
	tests := []struct {
		license  string
		expected LicenseCategory
	}{
		{"MIT", Permissive},
		{"Apache-2.0", Permissive},
		{"BSD-3-Clause", Permissive},
		{"ISC", Permissive},
		{"GPL-3.0", Copyleft},
		{"AGPL-3.0-only", Copyleft},
		{"LGPL-2.1", Copyleft},
		{"MPL-2.0", Copyleft},
		{"CustomNonStandard", Unknown},
	}

	for _, tt := range tests {
		got := ClassifyLicense(tt.license)
		if got != tt.expected {
			t.Errorf("ClassifyLicense(%q) = %s; want %s", tt.license, got, tt.expected)
		}
	}
}

// TestAnalyzeGraphLicenses verifies license scanning over a DependencyGraph.
func TestAnalyzeGraphLicenses(t *testing.T) {
	graph := types.NewDependencyGraph()
	node1 := graph.AddNode("express", "4.18.2", types.Production, true)
	node1.Vulnerabilities = nil // test node
	node2 := graph.AddNode("gpl-lib", "1.0.0", types.Production, false)
	_ = node2

	// Mock license metadata map
	licensesMap := map[string]string{
		"express@4.18.2": "MIT",
		"gpl-lib@1.0.0":  "GPL-3.0",
	}

	findings := AnalyzeGraphLicenses(graph, licensesMap)
	if len(findings) != 2 {
		t.Fatalf("expected 2 license findings, got %d", len(findings))
	}

	hasCopyleft := false
	for _, f := range findings {
		if f.Category == Copyleft {
			hasCopyleft = true
			if f.PackageName != "gpl-lib" {
				t.Errorf("expected gpl-lib to be copyleft, got %s", f.PackageName)
			}
		}
	}

	if !hasCopyleft {
		t.Errorf("expected copyleft finding for gpl-lib")
	}
}

func TestAnalyzeResultLicensesAndExtractLockfileLicenses(t *testing.T) {
	dir := t.TempDir()

	npmLockPath := filepath.Join(dir, "package-lock.json")
	npmLockJSON := `{
		"packages": {
			"": {"name": "root", "version": "1.0.0"},
			"node_modules/lodash": {"version": "4.17.21", "license": "MIT"},
			"node_modules/dual": {"name": "dual", "version": "2.0.0", "license": ["MIT", "Apache-2.0"]},
			"node_modules/legacy": {"version": "1.2.3", "license": {"type": "GPL-3.0-only"}}
		}
	}`
	if err := os.WriteFile(npmLockPath, []byte(npmLockJSON), 0o600); err != nil {
		t.Fatalf("WriteFile npm: %v", err)
	}

	npmLicenses := ExtractLockfileLicenses(npmLockPath)
	if npmLicenses["lodash@4.17.21"] != "MIT" {
		t.Errorf("lodash license = %q, want MIT", npmLicenses["lodash@4.17.21"])
	}
	if npmLicenses["dual@2.0.0"] != "MIT OR Apache-2.0" {
		t.Errorf("dual license = %q, want MIT OR Apache-2.0", npmLicenses["dual@2.0.0"])
	}
	if npmLicenses["legacy@1.2.3"] != "GPL-3.0-only" {
		t.Errorf("legacy license = %q, want GPL-3.0-only", npmLicenses["legacy@1.2.3"])
	}

	composerLockPath := filepath.Join(dir, "composer.lock")
	composerJSON := `{
		"packages": [{"name": "monolog/monolog", "version": "v3.5.0", "license": ["MIT"]}],
		"packages-dev": [{"name": "phpunit/phpunit", "version": "10.5.0", "license": ["BSD-3-Clause"]}]
	}`
	if err := os.WriteFile(composerLockPath, []byte(composerJSON), 0o600); err != nil {
		t.Fatalf("WriteFile composer: %v", err)
	}

	compLicenses := ExtractLockfileLicenses(composerLockPath)
	if compLicenses["monolog/monolog@3.5.0"] != "MIT" || compLicenses["phpunit/phpunit@10.5.0"] != "BSD-3-Clause" {
		t.Errorf("unexpected composer licenses: %+v", compLicenses)
	}

	result := &types.ScanResult{
		Dependencies: []types.Dependency{
			{Name: "legacy", Version: "1.2.3"},
			{Name: "lodash", Version: "4.17.21"},
			{Name: "unlisted", Version: "0.1.0"},
		},
	}
	findings := AnalyzeResultLicenses(result, npmLicenses)
	if len(findings) != 3 {
		t.Fatalf("AnalyzeResultLicenses len = %d, want 3", len(findings))
	}
	if findings[0].PackageName != "legacy" || findings[0].Category != Copyleft {
		t.Errorf("findings[0] = %+v, want legacy Copyleft", findings[0])
	}
	if findings[1].PackageName != "lodash" || findings[1].Category != Permissive {
		t.Errorf("findings[1] = %+v, want lodash Permissive", findings[1])
	}
	if findings[2].PackageName != "unlisted" || findings[2].Category != Unknown {
		t.Errorf("findings[2] = %+v, want unlisted Unknown", findings[2])
	}
}
