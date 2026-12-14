package main

import (
	"net/http"
	"testing"
)

func TestHSTSAcceptsLongMaxAge(t *testing.T) {
	h := http.Header{}
	h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	ok, note := checkHSTS(h)
	if !ok {
		t.Fatalf("expected acceptance: %s", note)
	}
}

func TestCSPRequiresSourceDirective(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Security-Policy", "upgrade-insecure-requests")
	ok, note := checkCSP(h)
	if ok {
		t.Fatalf("expected rejection: %s", note)
	}
}

func TestReferrerRejectsUnsafeURL(t *testing.T) {
	h := http.Header{}
	h.Set("Referrer-Policy", "unsafe-url")
	ok, note := checkReferrerPolicy(h)
	if ok {
		t.Fatalf("expected rejection: %s", note)
	}
}
