package github

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/guttenbergovitz/angry-turnip/internal/types"
)

func TestQueryGHSAGraphQLAndRESTFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/graphql":
			if r.Header.Get("Authorization") == "token bad-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{
				"data": {
					"securityAdvisory": {
						"ghsaId": "GHSA-1111-2222-3333",
						"summary": "GraphQL summary",
						"description": "GraphQL description",
						"severity": "HIGH",
						"cvss": {"score": 8.1, "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
						"publishedAt": "2026-02-01T00:00:00Z",
						"identifiers": [{"type": "CVE", "value": "CVE-2026-1111"}]
					}
				}
			}`))
		case "/advisories/GHSA-1111-2222-3333":
			_, _ = w.Write([]byte(`{
				"ghsa_id": "GHSA-1111-2222-3333",
				"summary": "REST summary",
				"description": "REST description",
				"severity": "critical",
				"cvss": {"score": 9.1, "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
				"published_at": "2026-02-01T00:00:00Z",
				"identifiers": [{"type": "CVE", "value": "CVE-2026-1111"}]
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Authenticated GraphQL path
	authClient := New("good-token", 5)
	authClient.endpoint = srv.URL
	vuln, err := authClient.QueryGHSA("GHSA-1111-2222-3333")
	if err != nil {
		t.Fatalf("QueryGHSA (GraphQL) error: %v", err)
	}
	if vuln.Summary != "GraphQL summary" || vuln.CVEID != "CVE-2026-1111" || vuln.CVSSScore != 8.1 || vuln.Severity != types.High {
		t.Fatalf("unexpected GraphQL result: %+v", vuln)
	}

	// 2. Fallback to REST when GraphQL auth fails
	fallbackClient := New("bad-token", 5)
	fallbackClient.endpoint = srv.URL
	restVuln, err := fallbackClient.QueryGHSA("GHSA-1111-2222-3333")
	if err != nil {
		t.Fatalf("QueryGHSA (REST fallback) error: %v", err)
	}
	if restVuln.Summary != "REST summary" || restVuln.CVSSScore != 9.1 || restVuln.Severity != types.Critical {
		t.Fatalf("unexpected REST fallback result: %+v", restVuln)
	}

	// 3. Unauthenticated direct REST path + 404
	unauthClient := New("", 5)
	unauthClient.endpoint = srv.URL
	if _, err := unauthClient.QueryGHSA("GHSA-missing"); err == nil {
		t.Fatal("expected error for missing GHSA")
	}
}
