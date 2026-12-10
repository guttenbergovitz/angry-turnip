package npm

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGetReleaseDate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/lodash/4.17.21":
			_, _ = w.Write([]byte(`{"time": {"4.17.21": "2021-02-20T15:42:16.891Z"}}`))
		case "/lodash/0.0.0":
			_, _ = w.Write([]byte(`{"time": {}}`))
		case "/missing/1.0.0":
			http.NotFound(w, r)
		default:
			http.Error(w, "server error", http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	client := New(srv.URL, 5)

	rel, err := client.GetReleaseDate("lodash", "4.17.21")
	if err != nil || rel == nil {
		t.Fatalf("GetReleaseDate(lodash@4.17.21) = %v, %v; want non-nil timestamp", rel, err)
	}
	if rel.Year() != 2021 {
		t.Fatalf("Year = %d, want 2021", rel.Year())
	}

	// Missing version in time map returns nil, nil
	if rel, err := client.GetReleaseDate("lodash", "0.0.0"); err != nil || rel != nil {
		t.Fatalf("expected nil, nil for missing version key; got %v, %v", rel, err)
	}

	// 404 returns nil, nil
	if rel, err := client.GetReleaseDate("missing", "1.0.0"); err != nil || rel != nil {
		t.Fatalf("expected nil, nil for 404; got %v, %v", rel, err)
	}

	// 500 returns error
	if _, err := client.GetReleaseDate("broken", "1.0.0"); err == nil {
		t.Fatal("expected error for HTTP 500")
	}
}
