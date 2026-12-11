package types

import (
	"testing"
	"time"
)

func TestComputeTemporalMetadata(t *testing.T) {
	pkgReleased := time.Date(2024, 3, 15, 0, 0, 0, 0, time.UTC)
	before := time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC)
	same := time.Date(2024, 3, 15, 0, 0, 0, 0, time.UTC)
	after := time.Date(2024, 4, 1, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name            string
		packageReleased *time.Time
		vuln            Vulnerability
		wantBefore      bool
	}{
		{
			name:            "nil_release_date",
			packageReleased: nil,
			vuln:            Vulnerability{ID: "CVE-2024-0001", PublishedAt: &before},
			wantBefore:      false,
		},
		{
			name:            "nil_published_date",
			packageReleased: &pkgReleased,
			vuln:            Vulnerability{ID: "CVE-2024-0002", PublishedAt: nil},
			wantBefore:      false,
		},
		{
			name:            "published_before_release_flagged_as_metadata_only",
			packageReleased: &pkgReleased,
			vuln:            Vulnerability{ID: "CVE-2024-0003", PublishedAt: &before},
			wantBefore:      true,
		},
		{
			name:            "published_on_release_day",
			packageReleased: &pkgReleased,
			vuln:            Vulnerability{ID: "CVE-2024-0004", PublishedAt: &same},
			wantBefore:      false,
		},
		{
			name:            "published_after_release",
			packageReleased: &pkgReleased,
			vuln:            Vulnerability{ID: "CVE-2024-0005", PublishedAt: &after},
			wantBefore:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			meta := ComputeTemporalMetadata(tt.packageReleased, tt.vuln)
			if meta.PublishedBeforeRelease != tt.wantBefore {
				t.Errorf("PublishedBeforeRelease = %v, want %v", meta.PublishedBeforeRelease, tt.wantBefore)
			}
		})
	}
}

func TestSeverityNormalisationAndComparison(t *testing.T) {
	if got := NormaliseSeverity(""); got != Unknown {
		t.Errorf("NormaliseSeverity(\"\") = %q, want %q", got, Unknown)
	}
	if got := NormaliseSeverity("unrecognised"); got != Unknown {
		t.Errorf("NormaliseSeverity(\"unrecognised\") = %q, want %q", got, Unknown)
	}
	if got := NormaliseSeverity("HIGH"); got != High {
		t.Errorf("NormaliseSeverity(\"HIGH\") = %q, want %q", got, High)
	}
	if !High.HigherOrEqualThan(Medium) {
		t.Error("expected High >= Medium to be true")
	}
	if Unknown.HigherOrEqualThan(Low) {
		t.Error("expected Unknown >= Low to be false")
	}
	if got := SeverityFromCVSS(0); got != Unknown {
		t.Errorf("SeverityFromCVSS(0) = %q, want %q", got, Unknown)
	}
	if got := DeriveCVSSFromSeverity(Unknown); got != 0.0 {
		t.Errorf("DeriveCVSSFromSeverity(Unknown) = %v, want 0.0", got)
	}

	cvssToSev := []struct {
		score float64
		want  Severity
	}{
		{9.8, Critical},
		{9.0, Critical},
		{8.1, High},
		{7.0, High},
		{5.5, Medium},
		{4.0, Medium},
		{2.5, Low},
		{0.1, Low},
		{-1.0, Unknown},
	}
	for _, tc := range cvssToSev {
		if got := SeverityFromCVSS(tc.score); got != tc.want {
			t.Errorf("SeverityFromCVSS(%v) = %q, want %q", tc.score, got, tc.want)
		}
	}

	sevToCVSS := []struct {
		sev  Severity
		want float64
	}{
		{Critical, 9.5},
		{High, 7.5},
		{Medium, 5.0},
		{Low, 2.5},
		{Unknown, 0.0},
	}
	for _, tc := range sevToCVSS {
		if got := DeriveCVSSFromSeverity(tc.sev); got != tc.want {
			t.Errorf("DeriveCVSSFromSeverity(%q) = %v, want %v", tc.sev, got, tc.want)
		}
	}
}

func TestDependencyGraphDepthsAndPaths(t *testing.T) {
	g := NewDependencyGraph()
	a := g.AddNode("pkg-a", "1.0.0", Production, true)
	// Adding duplicate node returns existing node
	if g.AddNode("pkg-a", "1.0.0", Production, true) != a {
		t.Fatalf("expected AddNode to return existing node")
	}
	b := g.AddNode("pkg-b", "2.0.0", Production, false)
	c := g.AddNode("pkg-c", "3.0.0", Production, false)
	g.Root = append(g.Root, "pkg-a@1.0.0")

	g.AddEdge("pkg-a@1.0.0", "pkg-b@2.0.0")
	g.AddEdge("pkg-b@2.0.0", "pkg-c@3.0.0")
	// Add cycle c -> b to verify GetVulnerablePath terminates safely
	g.AddEdge("pkg-c@3.0.0", "pkg-b@2.0.0")

	g.CalculateDepths()
	if a.Depth != 0 || b.Depth != 1 || c.Depth != 2 {
		t.Fatalf("unexpected depths: a=%d b=%d c=%d", a.Depth, b.Depth, c.Depth)
	}

	path := g.GetVulnerablePath("pkg-c@3.0.0")
	if len(path) != 3 || path[0] != "pkg-a@1.0.0" || path[1] != "pkg-b@2.0.0" || path[2] != "pkg-c@3.0.0" {
		t.Fatalf("unexpected vulnerable path: %v", path)
	}

	// Non-existent node returns 1-element slice with nodeKey
	if missing := g.GetVulnerablePath("missing@0.0.0"); len(missing) != 1 || missing[0] != "missing@0.0.0" {
		t.Fatalf("unexpected missing path: %v", missing)
	}
}
