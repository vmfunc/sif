/*
·━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━·
:                                                                               :
:   █▀ █ █▀▀   ·   Blazing-fast pentesting suite                                :
:   ▄█ █ █▀    ·   BSD 3-Clause License                                         :
:                                                                               :
:   (c) 2022-2026 vmfunc, xyzeva,                                               :
:                 lunchcat alumni & contributors                                :
:                                                                               :
·━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━·
*/

package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/vmfunc/sif/internal/httpx"
	"github.com/vmfunc/sif/internal/logger"
	"github.com/vmfunc/sif/internal/output"
)

// netapiBaseURL is a var so tests can repoint it at a fixture.
var netapiBaseURL = "https://netapi.com/api-json/"

// netapiResolve is a var so tests can resolve hosts without touching dns.
var netapiResolve = resolveHostname

// NetAPIResult holds the NetAPI reputation and registration data for a target.
// HostCheck and IPCheck come from the free compromised-check method, Rank from
// the free domain-rank method. Domain needs NETAPI_API_KEY (lookup-domain).
type NetAPIResult struct {
	Host      string            `json:"host"`
	IP        string            `json:"ip,omitempty"`
	HostCheck *NetAPIListing    `json:"host_check,omitempty"`
	IPCheck   *NetAPIListing    `json:"ip_check,omitempty"`
	Rank      *NetAPIRank       `json:"rank,omitempty"`
	Domain    *NetAPIDomainInfo `json:"domain,omitempty"`
}

// NetAPIListing is the answer of compromised-check for a domain or an IP.
type NetAPIListing struct {
	Value        string `json:"value"`
	Type         string `json:"type"`
	ListedNow    bool   `json:"listed_now"`
	ListedEver   bool   `json:"listed_ever"`
	MatchedValue string `json:"matched_value,omitempty"`
	FirstSeen    string `json:"first_seen,omitempty"`
	LastSeen     string `json:"last_seen,omitempty"`
	BlockReason  string `json:"block_reason,omitempty"`
	ThreatType   string `json:"threat_type,omitempty"`
}

// NetAPIRank is the answer of domain-rank. Rank is 0 outside the Top 1M.
type NetAPIRank struct {
	Domain    string `json:"domain"`
	InTop1M   bool   `json:"in_top_1m"`
	Rank      int    `json:"rank,omitempty"`
	TLD       string `json:"tld,omitempty"`
	RankInTLD int    `json:"rank_in_tld,omitempty"`
}

// NetAPIDomainInfo is the answer of lookup-domain (token required).
type NetAPIDomainInfo struct {
	Domain            string           `json:"domain"`
	Found             bool             `json:"found"`
	DNS               []string         `json:"dns,omitempty"`
	Hostname          string           `json:"hostname,omitempty"`
	IP                string           `json:"ip,omitempty"`
	IPCountry         string           `json:"ip_country,omitempty"`
	Network           *NetAPINetwork   `json:"network,omitempty"`
	IPDomains         int              `json:"ip_domains,omitempty"`
	RegisteredOn      string           `json:"registered_on,omitempty"`
	ExpiresOn         string           `json:"expires_on,omitempty"`
	Registrar         *NetAPIRegistrar `json:"registrar,omitempty"`
	InCompromisedFeed bool             `json:"in_compromised_feed"`
}

// NetAPINetwork is the autonomous system that announces the domain's IP.
type NetAPINetwork struct {
	ASN  int    `json:"asn"`
	Name string `json:"name"`
}

// NetAPIRegistrar is the registrar of the domain.
type NetAPIRegistrar struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

// netapiErrorResponse is the json error body every failing call returns.
type netapiErrorResponse struct {
	Error struct {
		Code       string `json:"code"`
		Message    string `json:"message"`
		RetryAfter int    `json:"retry_after"`
	} `json:"error"`
}

// NetAPI checks the target host and its IP against the NetAPI compromised
// lists, reads the host's Top 1M rank and, when NETAPI_API_KEY is set, looks up
// the domain's registration, dns and network data. The first two need no key.
func NetAPI(targetURL string, timeout time.Duration, logdir string) (*NetAPIResult, error) {
	output.ScanStart("NetAPI lookup")

	spin := output.NewSpinner("querying NetAPI")
	spin.Start()

	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		spin.Stop()
		return nil, fmt.Errorf("failed to parse URL: %w", err)
	}
	hostname := strings.TrimSuffix(strings.ToLower(parsedURL.Hostname()), ".")
	if hostname == "" {
		spin.Stop()
		return nil, fmt.Errorf("no hostname in %q", targetURL)
	}

	client := httpx.Client(timeout)
	apiKey := os.Getenv("NETAPI_API_KEY")
	result := &NetAPIResult{Host: hostname}
	answered := 0
	isIP := net.ParseIP(hostname) != nil

	spin.Update("checking " + hostname + " against the NetAPI compromised lists")
	if listing, err := queryNetAPIListing(client, hostname, apiKey); err != nil {
		output.Warn("NetAPI compromised check for %s failed: %v", hostname, err)
	} else {
		result.HostCheck = listing
		answered++
	}

	if isIP {
		result.IP = hostname
	} else {
		if ip, err := netapiResolve(hostname); err != nil {
			output.Warn("Failed to resolve hostname %s: %v", hostname, err)
		} else {
			result.IP = ip
			spin.Update("checking " + ip + " against the NetAPI compromised lists")
			if listing, err := queryNetAPIListing(client, ip, apiKey); err != nil {
				output.Warn("NetAPI compromised check for %s failed: %v", ip, err)
			} else {
				result.IPCheck = listing
				answered++
			}
		}

		spin.Update("reading the NetAPI Top 1M rank of " + hostname)
		if rank, err := queryNetAPIRank(client, hostname, apiKey); err != nil {
			output.Warn("NetAPI domain rank for %s failed: %v", hostname, err)
		} else {
			result.Rank = rank
			answered++
		}

		// domain-rank reduces www.example.com to example.com. lookup-domain
		// wants the registered domain, so reuse that when it came back.
		domain := hostname
		if result.Rank != nil && result.Rank.Domain != "" {
			domain = result.Rank.Domain
		}
		if apiKey == "" {
			output.Info("NETAPI_API_KEY not set, skipping the NetAPI domain lookup (the compromised check and rank need no key)")
		} else {
			spin.Update("looking up " + domain + " in NetAPI")
			if info, err := queryNetAPIDomain(client, domain, apiKey); err != nil {
				output.Warn("NetAPI domain lookup for %s failed: %v", domain, err)
			} else {
				result.Domain = info
				answered++
			}
		}
	}

	spin.Stop()

	if answered == 0 {
		return nil, errors.New("no NetAPI request succeeded")
	}

	if logdir != "" {
		sanitizedURL := stripScheme(targetURL)
		if err := logger.WriteHeader(sanitizedURL, logdir, "NetAPI lookup"); err != nil {
			output.Error("Error writing log header: %v", err)
		}
		logger.Write(sanitizedURL, logdir, formatNetAPIResults(result))
	}

	printNetAPIResults(result)

	listed := 0
	for _, l := range []*NetAPIListing{result.HostCheck, result.IPCheck} {
		if l != nil && l.ListedNow {
			listed++
		}
	}
	output.ScanComplete("NetAPI lookup", listed, "listed")
	return result, nil
}

func queryNetAPIListing(client *http.Client, value, apiKey string) (*NetAPIListing, error) {
	body, err := doNetAPIRequest(client, url.Values{"method": {"compromised-check"}, "value": {value}}, apiKey)
	if err != nil {
		return nil, err
	}
	// json null leaves a string field empty, so the optional fields need no
	// pointer types.
	var listing NetAPIListing
	if err := json.Unmarshal(body, &listing); err != nil {
		return nil, fmt.Errorf("parse compromised-check response: %w", err)
	}
	return &listing, nil
}

func queryNetAPIRank(client *http.Client, domain, apiKey string) (*NetAPIRank, error) {
	body, err := doNetAPIRequest(client, url.Values{"method": {"domain-rank"}, "domain": {domain}}, apiKey)
	if err != nil {
		return nil, err
	}
	var rank NetAPIRank
	if err := json.Unmarshal(body, &rank); err != nil {
		return nil, fmt.Errorf("parse domain-rank response: %w", err)
	}
	return &rank, nil
}

func queryNetAPIDomain(client *http.Client, domain, apiKey string) (*NetAPIDomainInfo, error) {
	body, err := doNetAPIRequest(client, url.Values{"method": {"lookup-domain"}, "domain": {domain}}, apiKey)
	if err != nil {
		return nil, err
	}
	var info NetAPIDomainInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, fmt.Errorf("parse lookup-domain response: %w", err)
	}
	return &info, nil
}

// doNetAPIRequest makes a GET to the NetAPI JSON API. The token is optional for
// the free methods and raises their limits when it is set.
func doNetAPIRequest(client *http.Client, params url.Values, apiKey string) ([]byte, error) {
	reqURL := netapiBaseURL + "?" + params.Encode()
	req, err := http.NewRequestWithContext(context.TODO(), http.MethodGet, reqURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}

	resp, err := client.Do(req) //nolint:bodyclose // drained and closed via httpx.DrainClose
	if err != nil {
		return nil, fmt.Errorf("NetAPI request failed: %w", err)
	}
	defer httpx.DrainClose(resp)

	body, err := io.ReadAll(io.LimitReader(resp.Body, 5*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		var apiErr netapiErrorResponse
		if json.Unmarshal(body, &apiErr) == nil && apiErr.Error.Code != "" {
			msg := fmt.Sprintf("NetAPI %s (status %d): %s", apiErr.Error.Code, resp.StatusCode, apiErr.Error.Message)
			if apiErr.Error.RetryAfter > 0 {
				msg += fmt.Sprintf(" (retry after %ds)", apiErr.Error.RetryAfter)
			}
			return nil, errors.New(msg)
		}
		return nil, fmt.Errorf("NetAPI API error (status %d)", resp.StatusCode)
	}

	return body, nil
}

// netapiListingLine renders one compromised-check answer as a short line.
func netapiListingLine(l *NetAPIListing) string {
	switch {
	case l.ListedNow:
		line := l.Value + " is listed now"
		if l.MatchedValue != "" && l.MatchedValue != l.Value {
			line += " (as " + l.MatchedValue + ")"
		}
		if l.BlockReason != "" {
			line += ": " + l.BlockReason
		}
		if l.FirstSeen != "" {
			line += ", first seen " + l.FirstSeen
		}
		return line
	case l.ListedEver:
		line := l.Value + " was listed before"
		if l.LastSeen != "" {
			line += ", last seen " + l.LastSeen
		}
		return line
	default:
		return l.Value + " is not listed"
	}
}

func printNetAPIResults(result *NetAPIResult) {
	output.Info("Host: %s", output.Highlight.Render(result.Host))
	for _, l := range []*NetAPIListing{result.HostCheck, result.IPCheck} {
		if l == nil {
			continue
		}
		if l.ListedNow {
			output.Warn("Compromised: %s", output.SeverityHigh.Render(netapiListingLine(l)))
		} else {
			output.Info("Compromised: %s", netapiListingLine(l))
		}
	}
	if r := result.Rank; r != nil {
		if r.InTop1M {
			output.Info("Top 1M rank: %d (%d in .%s)", r.Rank, r.RankInTLD, r.TLD)
		} else {
			output.Info("Top 1M rank: %s is not in the NetAPI Top 1M", r.Domain)
		}
	}
	if d := result.Domain; d != nil {
		for _, line := range netapiDomainLines(d) {
			output.Info("%s", line)
		}
	}
}

// netapiDomainLines renders the lookup-domain answer, shared by print and log.
func netapiDomainLines(d *NetAPIDomainInfo) []string {
	if !d.Found {
		return []string{"Domain: " + d.Domain + " is not in the NetAPI data"}
	}
	lines := []string{"Domain: " + d.Domain}
	if d.Registrar != nil && d.Registrar.Name != "" {
		lines = append(lines, "Registrar: "+d.Registrar.Name)
	}
	if d.RegisteredOn != "" || d.ExpiresOn != "" {
		lines = append(lines, fmt.Sprintf("Registered: %s, expires: %s", d.RegisteredOn, d.ExpiresOn))
	}
	if len(d.DNS) > 0 {
		lines = append(lines, "Nameservers: "+strings.Join(d.DNS, ", "))
	}
	if d.IP != "" {
		ip := d.IP
		if d.IPCountry != "" {
			ip += " (" + d.IPCountry + ")"
		}
		lines = append(lines, "IP: "+ip)
	}
	if d.Network != nil && d.Network.ASN > 0 {
		lines = append(lines, fmt.Sprintf("Network: AS%d %s", d.Network.ASN, d.Network.Name))
	}
	if d.IPDomains > 0 {
		lines = append(lines, "Domains on the same IP: "+strconv.Itoa(d.IPDomains))
	}
	return lines
}

func formatNetAPIResults(result *NetAPIResult) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Host: %s\n", result.Host))
	if result.IP != "" {
		sb.WriteString(fmt.Sprintf("IP: %s\n", result.IP))
	}
	for _, l := range []*NetAPIListing{result.HostCheck, result.IPCheck} {
		if l != nil {
			sb.WriteString(fmt.Sprintf("Compromised: %s\n", netapiListingLine(l)))
		}
	}
	if r := result.Rank; r != nil {
		if r.InTop1M {
			sb.WriteString(fmt.Sprintf("Top 1M rank: %d (%d in .%s)\n", r.Rank, r.RankInTLD, r.TLD))
		} else {
			sb.WriteString(fmt.Sprintf("Top 1M rank: %s is not in the NetAPI Top 1M\n", r.Domain))
		}
	}
	if result.Domain != nil {
		for _, line := range netapiDomainLines(result.Domain) {
			sb.WriteString(line + "\n")
		}
	}
	return sb.String()
}
