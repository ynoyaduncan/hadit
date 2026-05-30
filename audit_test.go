package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadURLsSkipsCommentsAndBlanks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "urls.txt")
	data := "# comment\n\nhttps://alpha.test/\nhttps://beta.test/\n"
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	urls, err := readURLs(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) != 2 {
		t.Fatalf("got %d urls", len(urls))
	}
}

func TestAuditScoresAllHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "geolocation=()")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	res := Audit(context.Background(), &http.Client{Timeout: time.Second}, srv.URL)
	if res.Err != "" {
		t.Fatal(res.Err)
	}
	if res.Score != res.MaxScore {
		t.Fatalf("score %d/%d", res.Score, res.MaxScore)
	}
}

func TestAuditRejectsUnsupportedScheme(t *testing.T) {
	res := Audit(context.Background(), http.DefaultClient, "ftp://alpha.test/")
	if res.Err == "" {
		t.Fatal("expected error")
	}
}

func TestHSTSRejectsShortMaxAge(t *testing.T) {
	h := http.Header{}
	h.Set("Strict-Transport-Security", "max-age=600")
	ok, note := checkHSTS(h)
	if ok {
		t.Fatalf("expected rejection, got %q", note)
	}
}
