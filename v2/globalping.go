package whodis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultGlobalpingEndpoint  = "https://api.globalping.io/v1"
	maximumGlobalpingRedirects = 5
)

// RemoteDNSMeasurement is one explicitly requested Globalping probe result.
type RemoteDNSMeasurement struct {
	Type          string        `json:"type,omitempty" yaml:"type,omitempty"`
	StatusCode    int           `json:"status_code,omitempty" yaml:"status_code,omitempty"`
	MeasurementID string        `json:"measurement_id" yaml:"measurement_id"`
	Status        string        `json:"status" yaml:"status"`
	Probe         string        `json:"probe,omitempty" yaml:"probe,omitempty"`
	Location      string        `json:"location,omitempty" yaml:"location,omitempty"`
	Resolver      string        `json:"resolver,omitempty" yaml:"resolver,omitempty"`
	Rcode         string        `json:"rcode,omitempty" yaml:"rcode,omitempty"`
	Duration      time.Duration `json:"duration_ns,omitempty" yaml:"duration_ns,omitempty"`
	Answers       []DNSRecord   `json:"answers,omitempty" yaml:"answers,omitempty"`
	Raw           string        `json:"raw,omitempty" yaml:"raw,omitempty"`
	Error         string        `json:"error,omitempty" yaml:"error,omitempty"`
}

func queryGlobalping(ctx context.Context, name string, types []uint16, options DNSOptions) ([]RemoteDNSMeasurement, error) {
	queries := make([]globalpingQuery, 0, len(types))
	for _, id := range types {
		queries = append(queries, globalpingQuery{"dns", dnsTypeName(id)})
	}
	return runGlobalping(ctx, name, queries, options)
}

// RemoteProbeMeasurement uses the same location, timing and output fields as DNS.
type RemoteProbeMeasurement = RemoteDNSMeasurement
type globalpingQuery struct{ kind, rr string }

func queryGlobalpingProbes(ctx context.Context, name string, options DNSOptions) ([]RemoteProbeMeasurement, error) {
	return runGlobalping(ctx, name, []globalpingQuery{{kind: "http"}, {kind: "ping"}, {kind: "mtr"}}, options)
}

func runGlobalping(ctx context.Context, name string, queries []globalpingQuery, options DNSOptions) ([]RemoteProbeMeasurement, error) {
	limit := options.GlobalpingLimit
	if limit == 0 {
		limit = 3
	}
	if limit < 1 || limit > 10 {
		return nil, lookupError(ErrorInvalidInput, "Globalping limit must be between 1 and 10", nil)
	}
	endpoint := strings.TrimRight(strings.TrimSpace(options.GlobalpingEndpoint), "/")
	if endpoint == "" {
		endpoint = defaultGlobalpingEndpoint
	}
	parsedEndpoint, err := validateGlobalpingEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	locations := make([]map[string]string, 0, len(options.GlobalpingLocations))
	for _, location := range options.GlobalpingLocations {
		if strings.TrimSpace(location) != "" {
			locations = append(locations, map[string]string{"magic": strings.TrimSpace(location)})
		}
	}
	client := options.GlobalpingHTTPClient
	if client == nil {
		client = &http.Client{Timeout: 12 * time.Second}
	}
	token := strings.TrimSpace(options.GlobalpingToken)
	client = globalpingTokenClient(client, parsedEndpoint)
	// Keep DNS batches sequential. The three explicit protocol probes share
	// the diagnosis deadline and collect their results in request order.
	results := make([][]RemoteProbeMeasurement, len(queries))
	errs := make([]error, len(queries))
	var group sync.WaitGroup
	for i, query := range queries {
		run := func() {
			payload := map[string]any{"target": name, "type": query.kind, "limit": limit, "locations": locations}
			if query.kind == "dns" {
				payload["measurementOptions"] = map[string]any{"query": map[string]string{"type": query.rr}}
			}
			results[i], errs[i] = measureGlobalping(ctx, client, endpoint, token, query.kind, payload)
		}
		if query.kind == "dns" {
			run()
		} else {
			group.Go(run)
		}
	}
	group.Wait()

	var measurements []RemoteProbeMeasurement
	var failures []string
	for i, batch := range results {
		if errs[i] != nil {
			failures = append(failures, errs[i].Error())
		}
		measurements = append(measurements, batch...)
	}
	if len(failures) > 0 {
		return measurements, lookupError(ErrorUnavailable, "Globalping: "+strings.Join(uniqueStrings(failures), "; "), nil)
	}
	return measurements, nil
}

func measureGlobalping(ctx context.Context, client *http.Client, endpoint, token, kind string, payload map[string]any) ([]RemoteProbeMeasurement, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/measurements", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", productUserAgent())
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	responseBody, readErr := readLimitedBody(response.Body, 2<<20)
	_ = response.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("globalping returned HTTP %s", response.Status)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(responseBody, &created); err != nil || created.ID == "" {
		return nil, errors.New("globalping returned an invalid measurement ID")
	}
	return pollGlobalping(ctx, client, endpoint, created.ID, token, kind)
}

func validateGlobalpingEndpoint(endpoint string) (*url.URL, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Scheme != "https" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, lookupError(ErrorInvalidInput, "Globalping endpoint must be an HTTPS URL without credentials, query, or fragment", err)
	}
	return parsed, nil
}

func globalpingTokenClient(client *http.Client, baseURL *url.URL) *http.Client {
	guarded := *client
	previous := guarded.CheckRedirect
	guarded.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if next.URL.User != nil || !strings.EqualFold(next.URL.Scheme, baseURL.Scheme) ||
			!strings.EqualFold(next.URL.Hostname(), baseURL.Hostname()) ||
			httpOriginPort(next.URL) != httpOriginPort(baseURL) {
			return errors.New("globalping redirect changed origin")
		}
		if len(via) >= maximumGlobalpingRedirects {
			return errors.New("too many Globalping redirects")
		}
		if previous != nil {
			return previous(next, via)
		}
		return nil
	}
	return &guarded
}

func pollGlobalping(ctx context.Context, client *http.Client, endpoint, id, token, kind string) ([]RemoteDNSMeasurement, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/measurements/"+url.PathEscape(id), nil)
		if err != nil {
			return nil, err
		}
		request.Header.Set("User-Agent", productUserAgent())
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response, err := client.Do(request)
		if err != nil {
			return nil, err
		}
		body, readErr := readLimitedBody(response.Body, 8<<20)
		_ = response.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return nil, fmt.Errorf("measurement %s returned HTTP %s", id, response.Status)
		}
		var status struct {
			Status  string `json:"status"`
			Results []struct {
				Probe struct {
					ID      any    `json:"id"`
					City    string `json:"city"`
					Country string `json:"country"`
					Network string `json:"network"`
				} `json:"probe"`
				Result struct {
					StatusCode any    `json:"statusCode"`
					Status     string `json:"status"`
					Resolver   string `json:"resolver"`
					RawOutput  string `json:"rawOutput"`
					Answers    []struct {
						Name  string `json:"name"`
						Type  string `json:"type"`
						TTL   uint32 `json:"ttl"`
						Value string `json:"value"`
					} `json:"answers"`
					Stats struct {
						Avg float64 `json:"avg"`
					} `json:"stats"`
					Timings struct {
						Total float64 `json:"total"`
					} `json:"timings"`
				} `json:"result"`
			} `json:"results"`
		}
		if err := json.Unmarshal(body, &status); err != nil {
			return nil, err
		}
		if status.Status == "in-progress" || status.Status == "queued" {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(750 * time.Millisecond):
				continue
			}
		}
		measurements := make([]RemoteDNSMeasurement, 0, len(status.Results))
		for _, item := range status.Results {
			measurement := RemoteDNSMeasurement{MeasurementID: id, Status: status.Status, Location: strings.Trim(strings.Join([]string{item.Probe.City, item.Probe.Country, item.Probe.Network}, ", "), ", "), Resolver: item.Result.Resolver, Duration: time.Duration(item.Result.Timings.Total * float64(time.Millisecond)), Raw: item.Result.RawOutput}
			if item.Probe.ID != nil {
				measurement.Probe = fmt.Sprint(item.Probe.ID)
			}
			if item.Result.Status != "" {
				measurement.Status = item.Result.Status
			}
			if number, ok := item.Result.StatusCode.(float64); ok {
				measurement.StatusCode = int(number)
				measurement.Rcode = strconv.Itoa(int(number))
			} else if code, ok := item.Result.StatusCode.(string); ok {
				measurement.Rcode = code
			}
			if kind != "dns" {
				measurement.Type = kind
				measurement.Rcode = ""
			}
			if measurement.Duration == 0 && (kind == "ping" || kind == "mtr") {
				measurement.Duration = time.Duration(item.Result.Stats.Avg * float64(time.Millisecond))
			}
			for _, answer := range item.Result.Answers {
				measurement.Answers = append(measurement.Answers, DNSRecord{Name: normalizeDNSName(answer.Name), Type: answer.Type, TTL: answer.TTL, Value: answer.Value})
			}
			measurements = append(measurements, measurement)
		}
		return measurements, nil
	}
}
