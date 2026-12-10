package nvd

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/guttenbergovitz/angry-turnip/internal/types"
)

func TestQueryCVE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cveId") != "CVE-2026-0001" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("apiKey") != "secret-key" {
			http.Error(w, "missing apiKey", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"totalResults": 1,
			"vulnerabilities": [{
				"cve": {
					"id": "CVE-2026-0001",
					"published": "2026-01-15T10:00:00Z",
					"descriptions": [
						{"lang": "es", "value": "Vulnerabilidad en el parser."},
						{"lang": "en", "value": "Remote code execution in foo. Further details follow."}
					],
					"metrics": {
						"cvssMetricV31": [{
							"cvssData": {
								"version": "3.1",
								"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
								"baseScore": 9.8,
								"baseSeverity": "CRITICAL"
							}
						}]
					}
				}
			}]
		}`))
	}))
	defer srv.Close()

	client := New(srv.URL, "secret-key", 5)
	vuln, err := client.QueryCVE("CVE-2026-0001")
	if err != nil {
		t.Fatalf("QueryCVE error: %v", err)
	}
	if vuln.CVEID != "CVE-2026-0001" {
		t.Fatalf("CVEID = %q, want CVE-2026-0001", vuln.CVEID)
	}
	if vuln.CVSSScore != 9.8 || vuln.Severity != types.Critical {
		t.Fatalf("got score=%.1f severity=%s, want 9.8 CRITICAL", vuln.CVSSScore, vuln.Severity)
	}
	if vuln.CVETitle != "Remote code execution in foo." {
		t.Fatalf("CVETitle = %q, want first sentence", vuln.CVETitle)
	}
	if vuln.PublishedAt == nil {
		t.Fatal("expected PublishedAt to be parsed")
	}
}

func TestQueryCVEFallbackMetricsAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("cveId") {
		case "CVE-V2":
			_, _ = w.Write([]byte(`{
				"vulnerabilities": [{
					"cve": {
						"id": "CVE-V2",
						"descriptions": [{"lang": "fr", "value": "A very long single sentence without punctuation before eighty characters so it should be truncated cleanly at seventy-seven chars"}],
						"metrics": {
							"cvssMetricV2": [{"cvssData": {"version": "2.0", "baseScore": 7.5}}]
						}
					}
				}]
			}`))
		case "CVE-EMPTY":
			_, _ = w.Write([]byte(`{"vulnerabilities": []}`))
		default:
			http.Error(w, "rate limited", http.StatusTooManyRequests)
		}
	}))
	defer srv.Close()

	client := New(srv.URL, "", 5)

	v2, err := client.QueryCVE("CVE-V2")
	if err != nil {
		t.Fatalf("QueryCVE(CVE-V2) error: %v", err)
	}
	if v2.Severity != types.High || v2.CVSSScore != 7.5 {
		t.Fatalf("v2 got %s (%.1f), want HIGH (7.5)", v2.Severity, v2.CVSSScore)
	}

	if _, err := client.QueryCVE("CVE-EMPTY"); err == nil {
		t.Fatal("expected error for empty vulnerabilities response")
	}
	if _, err := client.QueryCVE("CVE-429"); err == nil {
		t.Fatal("expected error for HTTP 429")
	}
}

func TestParseSeverity(t *testing.T) {
	cases := map[string]types.Severity{
		"CRITICAL":      types.Critical,
		"high":          types.High,
		"MEDIUM":        types.Medium,
		"low":           types.Low,
		"VERY CRITICAL": types.Critical,
		"none":          types.Unknown,
	}
	for input, want := range cases {
		if got := parseSeverity(input); got != want {
			t.Errorf("parseSeverity(%q) = %s, want %s", input, got, want)
		}
	}
}
