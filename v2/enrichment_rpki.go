package whodis

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type rpkiEnrichmentProvider struct{ networkPolicy NetworkPolicy }

func (*rpkiEnrichmentProvider) Name() string { return "rpki" }

type RouteObservation struct {
	Address    string
	OriginASN  string
	Prefix     string
	RPKIStatus string
	Source     string
}

func enrichmentJSON(ctx context.Context, endpoint string, params url.Values, policy NetworkPolicy, client *http.Client, out any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	if request.URL.RawQuery != "" {
		return fmt.Errorf("unexpected enrichment endpoint query")
	}
	request.URL.RawQuery = params.Encode()
	response, err := boundedGET(request, policy, client, 8*time.Second, nil)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("enrichment returned HTTP %d", response.StatusCode)
	}
	body, err := readLimitedBody(response.Body, maximumEnrichmentResponse)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

func (p *rpkiEnrichmentProvider) Enrich(ctx context.Context, seed InvestigationSeed, options EnrichmentOptions) (EnrichmentResult, error) {
	endpoint := strings.TrimSpace(options.Endpoint)
	if endpoint == "" {
		endpoint = "https://stat.ripe.net/data"
	}
	if err := validateHTTPSProviderURL(endpoint); err != nil {
		return EnrichmentResult{}, err
	}
	endpoint = strings.TrimRight(endpoint, "/")
	var result EnrichmentResult
	var firstFailure error
	usable := false
	for _, address := range seed.Addresses[:min(len(seed.Addresses), maximumProbeAddresses)] {
		ip, err := netip.ParseAddr(address)
		if err != nil || !publicNetworkAddress(ip) {
			continue
		}
		route := RouteObservation{Address: address, RPKIStatus: "unknown"}
		if options.CloudRangeStore != nil {
			if match, ok := options.CloudRangeStore.lookup(ip, func(m CloudRangeMatch) bool { return m.ASN != "" }); ok {
				route.OriginASN, route.Prefix, route.Source = match.ASN, match.Prefix.String(), match.Source
			}
		}
		err = p.route(ctx, endpoint, options.HTTPClient, ip, &route)
		result.Routes = append(result.Routes, route)
		if err != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("RPKI %s: %v", address, err))
			if firstFailure == nil {
				firstFailure = err
			}
		}
		if err == nil || strings.HasPrefix(route.Source, "import:") {
			usable = true
		}
		if route.RPKIStatus == "invalid" {
			result.Findings = append(result.Findings, Finding{ID: "network.rpki.invalid", Title: "Invalid RPKI origin", Severity: SeverityWarning, Summary: "The observed route origin failed ROA validation.", Evidence: findingEvidence("address", address, "prefix", route.Prefix, "asn", route.OriginASN, "source", endpoint)})
		}
	}
	if firstFailure != nil && !usable {
		return result, lookupError(ErrorUnavailable, "all RPKI lookups failed: "+firstFailure.Error(), firstFailure)
	}
	return result, nil
}

func (p *rpkiEnrichmentProvider) route(ctx context.Context, endpoint string, client *http.Client, ip netip.Addr, route *RouteObservation) error {
	var network struct {
		Data struct {
			ASNs   []json.Number `json:"asns"`
			Prefix string        `json:"prefix"`
		} `json:"data"`
	}
	if err := enrichmentJSON(ctx, endpoint+"/network-info/data.json", url.Values{"resource": {ip.String()}}, p.networkPolicy, client, &network); err != nil {
		return err
	}
	if len(network.Data.ASNs) == 0 {
		return fmt.Errorf("no announced origin")
	}
	asn, err := strconv.ParseUint(network.Data.ASNs[0].String(), 10, 32)
	if err != nil || asn == 0 {
		return fmt.Errorf("invalid origin ASN")
	}
	prefix, err := netip.ParsePrefix(network.Data.Prefix)
	if err != nil || !prefix.Contains(ip) {
		return fmt.Errorf("invalid announced prefix")
	}
	route.OriginASN, route.Prefix, route.Source = fmt.Sprintf("AS%d", asn), prefix.Masked().String(), endpoint
	var validation struct {
		Data struct {
			Status string `json:"status"`
		} `json:"data"`
	}
	params := url.Values{"resource": {route.OriginASN}, "prefix": {route.Prefix}}
	if err := enrichmentJSON(ctx, endpoint+"/rpki-validation/data.json", params, p.networkPolicy, client, &validation); err != nil {
		return err
	}
	switch status := strings.ToLower(validation.Data.Status); status {
	case "valid", "invalid", "unknown", "not-found":
		route.RPKIStatus = status
	case "invalid_asn", "invalid_length", "invalid-asn", "invalid-length":
		route.RPKIStatus = "invalid"
	case "not_found", "notfound":
		route.RPKIStatus = "not-found"
	default:
		return fmt.Errorf("unrecognized RPKI validation status")
	}
	return nil
}
