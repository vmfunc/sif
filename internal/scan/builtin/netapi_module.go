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

package builtin

import (
	"context"
	"fmt"
	"strings"

	"github.com/vmfunc/sif/internal/modules"
	"github.com/vmfunc/sif/internal/scan"
)

type NetAPIModule struct{}

func (m *NetAPIModule) Info() modules.Info {
	return modules.Info{
		ID:          "netapi-lookup",
		Name:        "NetAPI Domain Reputation",
		Author:      "sif",
		Severity:    "info",
		Description: "Checks the host and its IP against the NetAPI compromised lists and reads its Top 1M rank; with NETAPI_API_KEY also registrar, dates and network",
		Tags:        []string{"recon", "osint", "reputation", "whois"},
	}
}

func (m *NetAPIModule) Type() modules.ModuleType {
	return modules.TypeScript
}

func (m *NetAPIModule) Execute(ctx context.Context, target string, opts modules.Options) (*modules.Result, error) {
	netapiResult, err := scan.NetAPI(target, opts.Timeout, opts.LogDir)
	if err != nil {
		return nil, err
	}

	result := &modules.Result{
		ModuleID: m.Info().ID,
		Target:   target,
		Findings: []modules.Finding{},
	}

	if netapiResult == nil {
		return result, nil
	}

	finding := modules.Finding{
		URL:       target,
		Severity:  "info",
		Evidence:  fmt.Sprintf("NetAPI data found for %s", netapiResult.Host),
		Extracted: map[string]string{"host": netapiResult.Host},
	}

	if netapiResult.IP != "" {
		finding.Extracted["ip"] = netapiResult.IP
	}

	var listed []string
	for _, l := range []*scan.NetAPIListing{netapiResult.HostCheck, netapiResult.IPCheck} {
		if l == nil {
			continue
		}
		prefix := "compromised_" + l.Type
		finding.Extracted[prefix+"_listed_now"] = fmt.Sprintf("%t", l.ListedNow)
		finding.Extracted[prefix+"_listed_ever"] = fmt.Sprintf("%t", l.ListedEver)
		if l.BlockReason != "" {
			finding.Extracted[prefix+"_reason"] = l.BlockReason
		}
		if l.ThreatType != "" {
			finding.Extracted[prefix+"_threat_type"] = l.ThreatType
		}
		if l.LastSeen != "" {
			finding.Extracted[prefix+"_last_seen"] = l.LastSeen
		}
		if l.ListedNow {
			listed = append(listed, l.Value)
		}
	}

	if len(listed) > 0 {
		finding.Severity = "high"
		finding.Evidence = fmt.Sprintf("%s listed in the NetAPI compromised lists", strings.Join(listed, " and "))
	}

	if r := netapiResult.Rank; r != nil && r.InTop1M {
		finding.Extracted["top1m_rank"] = fmt.Sprintf("%d", r.Rank)
	}

	if d := netapiResult.Domain; d != nil && d.Found {
		if d.Registrar != nil && d.Registrar.Name != "" {
			finding.Extracted["registrar"] = d.Registrar.Name
		}
		if d.RegisteredOn != "" {
			finding.Extracted["registered_on"] = d.RegisteredOn
		}
		if d.ExpiresOn != "" {
			finding.Extracted["expires_on"] = d.ExpiresOn
		}
		if len(d.DNS) > 0 {
			finding.Extracted["nameservers"] = strings.Join(d.DNS, ", ")
		}
		if d.Network != nil && d.Network.ASN > 0 {
			finding.Extracted["asn"] = fmt.Sprintf("AS%d", d.Network.ASN)
			finding.Extracted["network"] = d.Network.Name
		}
		if d.IPDomains > 0 {
			finding.Extracted["ip_domain_count"] = fmt.Sprintf("%d", d.IPDomains)
		}
	}

	result.Findings = append(result.Findings, finding)
	return result, nil
}
