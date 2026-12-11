package version

import "testing"

func TestGetAndGetFull(t *testing.T) {
	oldVersion, oldCommit, oldDate := Version, Commit, Date
	t.Cleanup(func() {
		Version, Commit, Date = oldVersion, oldCommit, oldDate
	})

	Version = "v1.2.3"
	Commit = "1234567890abcdef"
	Date = "2026-12-11"

	if got := Get(); got != "v1.2.3 (1234567)" {
		t.Fatalf("Get() = %q, want %q", got, "v1.2.3 (1234567)")
	}
	if got := GetFull(); got != "v1.2.3 (1234567) built on 2026-12-11" {
		t.Fatalf("GetFull() = %q, want %q", got, "v1.2.3 (1234567) built on 2026-12-11")
	}
}
