package whodis

import (
	"context"
	"net/url"
	"strconv"
	"strings"
)

type ctEnrichmentProvider struct{ networkPolicy NetworkPolicy }

func (*ctEnrichmentProvider) Name() string { return "ct" }

func (p *ctEnrichmentProvider) Enrich(ctx context.Context, seed InvestigationSeed, options EnrichmentOptions) (EnrichmentResult, error) {
	domain, err := ParseDNSName(seed.Subject.Canonical)
	if err != nil {
		return EnrichmentResult{}, err
	}
	endpoint := strings.TrimSpace(options.Endpoint)
	if endpoint == "" {
		endpoint = "https://crt.sh/"
	}
	if err := validateHTTPSProviderURL(endpoint); err != nil {
		return EnrichmentResult{}, err
	}
	var rows []struct {
		Names      string `json:"name_value"`
		CommonName string `json:"common_name"`
		Timestamp  string `json:"entry_timestamp"`
	}
	params := url.Values{"q": {"%." + domain}, "output": {"json"}}
	if err := enrichmentJSON(ctx, endpoint, params, p.networkPolicy, options.HTTPClient, &rows); err != nil {
		return EnrichmentResult{}, err
	}
	limit := options.Limit
	if limit <= 0 || limit > maximumRelatedLimit {
		limit = defaultRelatedLimit
	}
	var related []RelatedObservation
	for _, row := range rows {
		observed := parseProviderTime(row.Timestamp)
		for name := range strings.SplitSeq(row.Names+"\n"+row.CommonName, "\n") {
			name = normalizeDNSName(name)
			if name == "" || name == domain || name == "www."+domain || !inDNSZone(name, domain) {
				continue
			}
			if _, err := ParseDNSName(strings.TrimPrefix(name, "*.")); err != nil {
				continue
			}
			related = append(related, RelatedObservation{Provider: "ct", Source: endpoint, RecordType: "historical-ct", Hostname: name, FirstSeen: observed, LastSeen: observed, Current: RelatedUnknown})
		}
	}
	related = deduplicateRelated(related)
	sortRelated(related)
	count := len(related)
	finding := Finding{ID: "ct.history", Title: "Historical Certificate Transparency observations", Severity: SeverityInfo,
		Summary:  "Certificate log names are historical observations. They establish neither ownership nor current DNS status.",
		Evidence: findingEvidence("source", endpoint, "domain", domain, "names", strconv.Itoa(count))}
	return EnrichmentResult{Related: related[:min(count, limit)], Total: count, Findings: []Finding{finding}}, nil
}
