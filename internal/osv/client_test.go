package osv

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/guttenbergovitz/angry-turnip/internal/types"
)

func TestQueryPackage(t *testing.T) {
	tests := []struct {
		name      string
		pkg       string
		version   string
		response  string
		wantVulns int
		wantErr   bool
	}{
		{
			name:    "vulnerable package",
			pkg:     "express",
			version: "4.18.0",
			response: `{
  "vulns": [
    {
      "id": "CVE-2024-1234",
      "summary": "XSS vulnerability",
      "severity": "medium",
      "published": "2024-01-15T00:00:00Z",
      "modified": "2024-01-20T00:00:00Z",
      "references": [
        {
          "type": "WEB",
          "url": "https://example.com/advisory"
        }
      ]
    }
  ]
}`,
			wantVulns: 1,
			wantErr:   false,
		},
		{
			name:      "no vulnerabilities",
			pkg:       "lodash",
			version:   "4.17.21",
			response:  `{"vulns": []}`,
			wantVulns: 0,
			wantErr:   false,
		},
		{
			name:      "valid response no vulns",
			pkg:       "safe-pkg",
			version:   "1.0.0",
			response:  `{"vulns": null}`,
			wantVulns: 0,
			wantErr:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create mock server
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					t.Errorf("expected POST, got %s", r.Method)
				}
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, tt.response)
			}))
			defer server.Close()

			client := New(server.URL, 10)
			vulns, err := client.Query(tt.pkg, tt.version)

			if (err != nil) != tt.wantErr {
				t.Errorf("Query() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if len(vulns) != tt.wantVulns {
				t.Errorf("vulnerability count: got %d, want %d", len(vulns), tt.wantVulns)
			}
		})
	}
}

func TestBatchQuery(t *testing.T) {
	pkgs := []struct {
		name    string
		version string
	}{
		{"express", "4.18.0"},
		{"lodash", "4.17.21"},
	}

	var batchCalls, singleCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/querybatch" {
			batchCalls++
			io.WriteString(w, `{"results":[{"vulns":[{"id":"CVE-2024-1234"}]},{"vulns":[]}]}`)
			return
		}
		singleCalls++
		io.WriteString(w, `{"vulns":[{"id":"CVE-2024-1234","summary":"test vuln","severity":"high"}]}`)
	}))
	defer server.Close()

	client := New(server.URL+"/v1/query", 10)
	results, err := client.BatchQuery(pkgs)
	if err != nil {
		t.Errorf("BatchQuery() error = %v", err)
		return
	}
	if len(results) != len(pkgs) {
		t.Errorf("results count: got %d, want %d", len(results), len(pkgs))
	}
	if batchCalls != 1 {
		t.Errorf("expected 1 batch call, got %d", batchCalls)
	}
	if singleCalls != 1 {
		t.Errorf("expected 1 single query call for hit package only, got %d", singleCalls)
	}
	if len(results["express@4.18.0"]) != 1 {
		t.Errorf("expected 1 vuln for express@4.18.0, got %d", len(results["express@4.18.0"]))
	}
	if len(results["lodash@4.17.21"]) != 0 {
		t.Errorf("expected 0 vulns for lodash@4.17.21, got %d", len(results["lodash@4.17.21"]))
	}
}

func TestQueryScopesFixedVersionsToMatchingPackage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{
  "vulns": [
    {
      "id": "OSV-2026-0001",
      "affected": [
        {
          "package": {"name": "express"},
          "ranges": [{"events": [{"fixed": "4.18.1"}]}]
        },
        {
          "package": {"name": "other-package"},
          "ranges": [{"events": [{"fixed": "9.9.9"}]}]
        }
      ]
    }
  ]
}`)
	}))
	defer server.Close()

	client := New(server.URL, 10)
	vulns, err := client.Query("express", "4.18.0")
	if err != nil {
		t.Fatalf("Query() error = %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected 1 vuln, got %d", len(vulns))
	}
	if got := vulns[0].FixedVersions; len(got) != 1 || got[0] != "4.18.1" {
		t.Fatalf("FixedVersions = %v, want [4.18.1]", got)
	}
}

func TestRiskScore(t *testing.T) {
	tests := []struct {
		name     string
		severity types.Severity
		inProd   bool
		wantMin  int
		wantMax  int
	}{
		{"critical in prod", types.Critical, true, 80, 100},
		{"high in prod", types.High, true, 60, 80},
		{"medium in prod", types.Medium, true, 40, 60},
		{"low in dev", types.Low, false, 0, 30},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score := CalculateRiskScore(tt.severity, tt.inProd)
			if score < tt.wantMin || score > tt.wantMax {
				t.Errorf("risk score %d not in range [%d, %d]", score, tt.wantMin, tt.wantMax)
			}
		})
	}
}
