package scan

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vmfunc/sif/internal/logger"
)

// netapiFixture stands in for netapi.com/api-json/. It answers the free methods
// for anyone and lookup-domain only with the test token, the way the real api
// answers 401 missing_token without one.
func netapiFixture(t *testing.T) (srv *httptest.Server, calls func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		mu.Lock()
		seen = append(seen, q.Get("method")+" "+q.Get("value")+q.Get("domain"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch q.Get("method") {
		case "compromised-check":
			if q.Get("value") == "203.0.113.7" {
				w.Write([]byte(`{"value":"203.0.113.7","type":"ip","listed_now":true,"listed_ever":true,"matched_value":"203.0.113.7","first_seen":"2026-12-01T10:00:00Z","last_seen":"2026-12-16T22:10:00Z","block_reason":"NetAPI network sensors: ssh brute force","threat_type":null,"registrar":null}`))
				return
			}
			w.Write([]byte(`{"value":"` + q.Get("value") + `","type":"domain","listed_now":false,"listed_ever":false,"matched_value":null,"first_seen":null,"last_seen":null,"block_reason":null,"threat_type":null,"registrar":null}`))
		case "domain-rank":
			w.Write([]byte(`{"domain":"example.com","in_top_1m":true,"rank":1234,"tld":"com","rank_in_tld":800}`))
		case "lookup-domain":
			if r.Header.Get("Authorization") != "Bearer test-token" {
				w.WriteHeader(http.StatusUnauthorized)
				w.Write([]byte(`{"error":{"code":"missing_token","message":"This method needs a NetAPI account."}}`))
				return
			}
			w.Write([]byte(`{"domain":"example.com","tld":"com","found":true,"dns":["a.iana-servers.net","b.iana-servers.net"],"dns_provider":null,"hostname":null,"ip":"203.0.113.7","ip_country":"US","network":{"asn":15133,"name":"Edgecast Inc."},"ip_domains":42,"registered_on":"1995-08-14","expires_on":"2027-08-13","registrar":{"id":376,"name":"RESERVED-Internet Assigned Numbers Authority","brand_name":null,"page":null},"whois_checked_on":"2026-12-01","last_seen":"2026-12-17","in_compromised_feed":false,"top1m_rank":1234}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error":{"code":"unknown_method","message":"Unknown method."}}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

func useNetAPIFixture(t *testing.T, srv *httptest.Server) {
	t.Helper()
	origURL, origResolve := netapiBaseURL, netapiResolve
	netapiBaseURL = srv.URL + "/api-json/"
	netapiResolve = func(host string) (string, error) {
		if host == "www.example.com" || host == "example.com" {
			return "203.0.113.7", nil
		}
		return "", errors.New("no such host")
	}
	t.Cleanup(func() { netapiBaseURL, netapiResolve = origURL, origResolve })
}

func TestNetAPI_WithoutKey(t *testing.T) {
	srv, calls := netapiFixture(t)
	useNetAPIFixture(t, srv)
	t.Setenv("NETAPI_API_KEY", "")

	result, err := NetAPI("https://www.example.com/login", 5*time.Second, "")
	if err != nil {
		t.Fatalf("NetAPI: %v", err)
	}
	if result.Host != "www.example.com" || result.IP != "203.0.113.7" {
		t.Errorf("unexpected host/ip: %+v", result)
	}
	if result.HostCheck == nil || result.HostCheck.ListedNow {
		t.Errorf("expected an unlisted host check, got %+v", result.HostCheck)
	}
	if result.IPCheck == nil || !result.IPCheck.ListedNow || result.IPCheck.BlockReason == "" {
		t.Errorf("expected a listed ip check with a reason, got %+v", result.IPCheck)
	}
	if result.IPCheck != nil && result.IPCheck.ThreatType != "" {
		t.Errorf("json null threat_type should stay empty, got %q", result.IPCheck.ThreatType)
	}
	if result.Rank == nil || result.Rank.Rank != 1234 || result.Rank.Domain != "example.com" {
		t.Errorf("expected rank 1234 for example.com, got %+v", result.Rank)
	}
	if result.Domain != nil {
		t.Errorf("lookup-domain must not run without a key, got %+v", result.Domain)
	}
	for _, c := range calls() {
		if strings.HasPrefix(c, "lookup-domain") {
			t.Errorf("lookup-domain was called without a key")
		}
	}
}

func TestNetAPI_WithKey(t *testing.T) {
	srv, calls := netapiFixture(t)
	useNetAPIFixture(t, srv)
	t.Setenv("NETAPI_API_KEY", "test-token")

	result, err := NetAPI("https://www.example.com", 5*time.Second, "")
	if err != nil {
		t.Fatalf("NetAPI: %v", err)
	}
	d := result.Domain
	if d == nil || !d.Found {
		t.Fatalf("expected a lookup-domain answer, got %+v", d)
	}
	if d.Registrar == nil || d.Registrar.Name == "" || d.RegisteredOn != "1995-08-14" || d.ExpiresOn != "2027-08-13" {
		t.Errorf("registration data not parsed: %+v", d)
	}
	if d.Network == nil || d.Network.ASN != 15133 || d.IPDomains != 42 || len(d.DNS) != 2 {
		t.Errorf("network data not parsed: %+v", d)
	}
	// the registered domain from domain-rank is looked up, not the www host.
	found := false
	for _, c := range calls() {
		if c == "lookup-domain example.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected lookup-domain for example.com, calls: %v", calls())
	}
}

func TestNetAPI_IPTarget(t *testing.T) {
	srv, calls := netapiFixture(t)
	useNetAPIFixture(t, srv)
	t.Setenv("NETAPI_API_KEY", "test-token")

	result, err := NetAPI("http://203.0.113.7:8080/", 5*time.Second, "")
	if err != nil {
		t.Fatalf("NetAPI: %v", err)
	}
	if result.HostCheck == nil || !result.HostCheck.ListedNow || result.IP != "203.0.113.7" {
		t.Errorf("expected the ip itself to be checked, got %+v", result)
	}
	if result.Rank != nil || result.Domain != nil {
		t.Errorf("rank and domain lookup do not apply to an ip target, got %+v", result)
	}
	if n := len(calls()); n != 1 {
		t.Errorf("expected exactly one call for an ip target, got %d: %v", n, calls())
	}
}

func TestNetAPI_LookupErrorIsNotFatal(t *testing.T) {
	srv, _ := netapiFixture(t)
	useNetAPIFixture(t, srv)
	t.Setenv("NETAPI_API_KEY", "wrong-token")

	result, err := NetAPI("https://example.com", 5*time.Second, "")
	if err != nil {
		t.Fatalf("a failed lookup-domain should not fail the scan: %v", err)
	}
	if result.Domain != nil || result.HostCheck == nil || result.Rank == nil {
		t.Errorf("expected the free answers only, got %+v", result)
	}
}

func TestNetAPI_AllRequestsFail(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		w.Write([]byte(`{"error":{"code":"rate_limited","message":"Too many requests.","retry_after":60}}`))
	}))
	defer srv.Close()
	useNetAPIFixture(t, srv)
	t.Setenv("NETAPI_API_KEY", "")

	if _, err := NetAPI("https://example.com", 5*time.Second, ""); err == nil {
		t.Error("expected an error when no request succeeds")
	}
}

func TestDoNetAPIRequest_ErrorBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		w.Write([]byte(`{"error":{"code":"rate_limited","message":"Too many requests.","retry_after":60}}`))
	}))
	defer srv.Close()
	orig := netapiBaseURL
	netapiBaseURL = srv.URL + "/"
	defer func() { netapiBaseURL = orig }()

	client := &http.Client{Timeout: 5 * time.Second}
	_, err := doNetAPIRequest(client, nil, "")
	if err == nil || !strings.Contains(err.Error(), "rate_limited") || !strings.Contains(err.Error(), "retry after 60s") {
		t.Errorf("expected the api error code and retry time, got %v", err)
	}
}

func TestNetAPI_WritesLog(t *testing.T) {
	srv, _ := netapiFixture(t)
	useNetAPIFixture(t, srv)
	t.Setenv("NETAPI_API_KEY", "test-token")
	dir := t.TempDir()

	if _, err := NetAPI("https://www.example.com", 5*time.Second, dir); err != nil {
		t.Fatalf("NetAPI: %v", err)
	}
	// logs are buffered and the handle stays open. close so the file is on
	// disk and the temp dir can be removed on windows.
	if err := logger.Close(); err != nil {
		t.Fatalf("close logs: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "www.example.com.log"))
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	for _, want := range []string{"203.0.113.7 is listed now", "Top 1M rank: 1234", "Network: AS15133", "Domains on the same IP: 42"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("log is missing %q:\n%s", want, data)
		}
	}
}
