package main

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type HeaderCheck struct {
	Name    string
	Present bool
	Note    string
}

type Result struct {
	URL        string
	StatusCode int
	Score      int
	MaxScore   int
	Checks     []HeaderCheck
	Err        string
}

type headerRule struct {
	name  string
	check func(http.Header) (bool, string)
}

var headerRules = []headerRule{
	{"Content-Security-Policy", checkCSP},
	{"Strict-Transport-Security", checkHSTS},
	{"X-Content-Type-Options", checkNoSniff},
	{"X-Frame-Options", checkFrameOptions},
	{"Referrer-Policy", checkReferrerPolicy},
	{"Permissions-Policy", checkPermissionsPolicy},
}

func Audit(ctx context.Context, client *http.Client, raw string) Result {
	res := Result{URL: raw, MaxScore: len(headerRules)}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		res.Err = "invalid url"
		return res
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		res.Err = "unsupported scheme"
		return res
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		res.Err = "build request"
		return res
	}
	req.Header.Set("User-Agent", "hadit/0.1")
	resp, err := client.Do(req)
	if err != nil {
		res.Err = "request failed"
		return res
	}
	defer resp.Body.Close()
	res.StatusCode = resp.StatusCode
	for _, rule := range headerRules {
		ok, note := rule.check(resp.Header)
		res.Checks = append(res.Checks, HeaderCheck{Name: rule.name, Present: ok, Note: note})
		if ok {
			res.Score++
		}
	}
	return res
}

func checkCSP(h http.Header) (bool, string) {
	v := strings.TrimSpace(h.Get("Content-Security-Policy"))
	if v == "" {
		return false, "missing"
	}
	lower := strings.ToLower(v)
	if strings.Contains(lower, "default-src") || strings.Contains(lower, "script-src") {
		return true, "policy present"
	}
	return false, "no default-src or script-src"
}

func checkHSTS(h http.Header) (bool, string) {
	v := strings.TrimSpace(h.Get("Strict-Transport-Security"))
	if v == "" {
		return false, "missing"
	}
	for _, part := range strings.Split(strings.ToLower(v), ";") {
		part = strings.TrimSpace(part)
		if !strings.HasPrefix(part, "max-age=") {
			continue
		}
		seconds, err := strconv.Atoi(strings.TrimPrefix(part, "max-age="))
		if err != nil {
			return false, "max-age is not a number"
		}
		if seconds < 15552000 {
			return false, "max-age below 180 days"
		}
		return true, "max-age accepted"
	}
	return false, "max-age absent"
}

func checkNoSniff(h http.Header) (bool, string) {
	if strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff") {
		return true, "nosniff"
	}
	return false, "missing or not nosniff"
}

func checkFrameOptions(h http.Header) (bool, string) {
	v := strings.ToUpper(strings.TrimSpace(h.Get("X-Frame-Options")))
	if v == "DENY" || v == "SAMEORIGIN" {
		return true, v
	}
	return false, "missing or weak"
}

func checkReferrerPolicy(h http.Header) (bool, string) {
	v := strings.TrimSpace(h.Get("Referrer-Policy"))
	if v == "" {
		return false, "missing"
	}
	if strings.EqualFold(v, "unsafe-url") {
		return false, "unsafe-url"
	}
	return true, "policy present"
}

func checkPermissionsPolicy(h http.Header) (bool, string) {
	if strings.TrimSpace(h.Get("Permissions-Policy")) == "" {
		return false, "missing"
	}
	return true, "policy present"
}
