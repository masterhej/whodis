package whodis

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxRangeBytes = 32 << 20

// Azure publishes versioned ServiceTags files. Import one locally or specify
// the desired download URL explicitly in Endpoints.
var cloudFeeds = map[string]string{
	"aws":          "https://ip-ranges.amazonaws.com/ip-ranges.json",
	"gcp":          "https://www.gstatic.com/ipranges/cloud.json",
	"cloudflare":   "https://api.cloudflare.com/client/v4/ips",
	"fastly":       "https://api.fastly.com/public-ip-list",
	"oracle":       "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
	"github":       "https://api.github.com/meta",
	"digitalocean": "https://www.digitalocean.com/geo/google.csv",
}

type CloudRangeMatch struct {
	Provider string       `json:"provider" yaml:"provider"`
	Service  string       `json:"service,omitempty" yaml:"service,omitempty"`
	Region   string       `json:"region,omitempty" yaml:"region,omitempty"`
	Prefix   netip.Prefix `json:"prefix" yaml:"prefix"`
	ASN      string       `json:"asn,omitempty" yaml:"asn,omitempty"`
	ASName   string       `json:"as_name,omitempty" yaml:"as_name,omitempty"`
	Source   string       `json:"source" yaml:"source"`
}

type CloudRangeStatus struct {
	Provider string    `json:"provider"`
	Source   string    `json:"source"`
	Updated  time.Time `json:"updated"`
	Count    int       `json:"count"`
	ETag     string    `json:"etag,omitempty"`
}

type CloudRangeRefreshOptions struct {
	NetworkPolicy NetworkPolicy
	HTTPClient    *http.Client
	Endpoints     map[string]string
	MaxAge        time.Duration
}

type rangeDataset struct {
	status CloudRangeStatus
	ranges map[netip.Prefix]CloudRangeMatch
}

// CloudRangeStore opens local snapshots only. Refresh is the only network operation.
type CloudRangeStore struct {
	dir      string
	mu       sync.RWMutex
	update   sync.Mutex
	datasets map[string]rangeDataset
}

var rangeProviderName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func NewCloudRangeStore(dir string) *CloudRangeStore {
	if dir == "" {
		if cache, err := os.UserCacheDir(); err == nil {
			dir = filepath.Join(cache, "whodis", "cloud-ranges")
		}
	}
	s := &CloudRangeStore{dir: dir, datasets: make(map[string]rangeDataset)}
	if dir == "" {
		return s
	}
	files, _ := os.ReadDir(dir)
	for _, file := range files {
		provider, ok := strings.CutSuffix(file.Name(), ".ranges")
		if !ok || !rangeProviderName.MatchString(provider) || !file.Type().IsRegular() {
			continue
		}
		data, err := readRangeFile(filepath.Join(dir, file.Name()), maxRangeBytes+(64<<10))
		if err != nil {
			continue
		}
		header, body, ok := bytes.Cut(data, []byte("\n"))
		var status CloudRangeStatus
		if !ok || len(body) > maxRangeBytes || json.Unmarshal(header, &status) != nil || status.Provider != provider {
			continue
		}
		ranges, err := parseCloudRanges(body, provider, status.Source)
		if err == nil {
			status.Count = len(ranges)
			s.datasets[provider] = rangeDataset{status, ranges}
		}
	}
	return s
}

func readRangeFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path) // #nosec G304 -- path is either a validated cache file in s.dir or an explicit user-supplied import file.
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readLimitedBody(file, limit)
}

func (s *CloudRangeStore) Status() []CloudRangeStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var statuses []CloudRangeStatus
	for _, ds := range s.datasets {
		statuses = append(statuses, ds.status)
	}
	slices.SortFunc(statuses, func(a, b CloudRangeStatus) int { return strings.Compare(a.Provider, b.Provider) })
	return statuses
}

func (s *CloudRangeStore) Lookup(addr netip.Addr) (CloudRangeMatch, bool) {
	return s.lookup(addr, nil)
}

func (s *CloudRangeStore) lookup(addr netip.Addr, accept func(CloudRangeMatch) bool) (CloudRangeMatch, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	addr = addr.Unmap()
	for bits := addr.BitLen(); bits >= 0; bits-- {
		prefix := netip.PrefixFrom(addr, bits).Masked()
		var best CloudRangeMatch
		for _, ds := range s.datasets {
			m, ok := ds.ranges[prefix]
			if !ok || accept != nil && !accept(m) {
				continue
			}
			if best.Provider == "" || m.Provider < best.Provider || m.Provider == best.Provider && m.Source < best.Source {
				best = m
			}
		}
		if best.Provider != "" {
			return best, true
		}
	}
	return CloudRangeMatch{}, false
}

func (s *CloudRangeStore) ImportFile(path, provider string) error {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if !rangeProviderName.MatchString(provider) {
		return fmt.Errorf("invalid range provider")
	}
	data, err := readRangeFile(path, maxRangeBytes)
	if err != nil {
		return err
	}
	s.update.Lock()
	defer s.update.Unlock()
	return s.publish(CloudRangeStatus{Provider: provider, Source: "import:" + provider}, data)
}

func (s *CloudRangeStore) publish(status CloudRangeStatus, data []byte) error {
	ranges, err := parseCloudRanges(data, status.Provider, status.Source)
	if err != nil {
		return err
	}
	status.Count = len(ranges)
	status.Updated = time.Now().UTC()
	if s.dir == "" {
		return fmt.Errorf("cloud cache directory unavailable")
	}
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, ".ranges-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = json.NewEncoder(tmp).Encode(status); err == nil {
		_, err = tmp.Write(data)
	}
	if closeErr := tmp.Close(); err != nil {
		return err
	} else if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(tmp.Name(), filepath.Join(s.dir, status.Provider+".ranges")); err != nil {
		return err
	}
	s.mu.Lock()
	s.datasets[status.Provider] = rangeDataset{status, ranges}
	s.mu.Unlock()
	return nil
}

func (s *CloudRangeStore) Refresh(ctx context.Context, providers []string, opts CloudRangeRefreshOptions) error {
	s.update.Lock()
	defer s.update.Unlock()
	endpoints := make(map[string]string, len(opts.Endpoints))
	for key, endpoint := range opts.Endpoints {
		key = strings.ToLower(strings.TrimSpace(key))
		if _, duplicate := endpoints[key]; duplicate {
			return fmt.Errorf("duplicate range endpoint for %q", key)
		}
		endpoints[key] = strings.TrimSpace(endpoint)
	}
	if len(providers) == 0 {
		if len(endpoints) == 0 {
			for provider := range cloudFeeds {
				providers = append(providers, provider)
			}
		}
		for provider := range endpoints {
			providers = append(providers, provider)
		}
	}
	var failures []error
	for _, provider := range uniqueLowerStrings(providers) {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		endpoint, configured := endpoints[provider]
		if !configured {
			endpoint = cloudFeeds[provider]
		}
		if endpoint == "" || !rangeProviderName.MatchString(provider) {
			failures = append(failures, fmt.Errorf("no range URL for %q, use ImportFile or configure Endpoints", provider))
			continue
		}
		if err := s.refreshOne(ctx, provider, endpoint, opts); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", provider, err))
		}
	}
	return errors.Join(failures...)
}

func (s *CloudRangeStore) refreshOne(ctx context.Context, provider, endpoint string, opts CloudRangeRefreshOptions) error {
	s.mu.RLock()
	prior := s.datasets[provider].status
	s.mu.RUnlock()
	if opts.MaxAge > 0 && (strings.HasPrefix(prior.Source, "import:") || prior.Source == endpoint && time.Since(prior.Updated) < opts.MaxAge) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	if request.URL.RawQuery != "" {
		return fmt.Errorf("range feed URL must not include a query")
	}
	if prior.Source == endpoint && prior.ETag != "" {
		request.Header.Set("If-None-Match", prior.ETag)
	}
	response, err := boundedGET(request, opts.NetworkPolicy, opts.HTTPClient, 30*time.Second, nil)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotModified && request.Header.Get("If-None-Match") != "" {
		original, err := readRangeFile(filepath.Join(s.dir, provider+".ranges"), maxRangeBytes+(64<<10))
		if err != nil {
			return err
		}
		_, body, ok := bytes.Cut(original, []byte("\n"))
		if !ok || len(body) > maxRangeBytes {
			return fmt.Errorf("invalid cached ranges")
		}
		return s.publish(prior, body)
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("range feed returned HTTP %d", response.StatusCode)
	}
	data, err := readLimitedBody(response.Body, maxRangeBytes)
	if err != nil {
		return err
	}
	return s.publish(CloudRangeStatus{Provider: provider, Source: endpoint, ETag: response.Header.Get("ETag")}, data)
}

// Standard transports always dial through NetworkPolicy, including injected
// TLS trust stores. A custom RoundTripper implements its own connection logic.
func boundedGET(req *http.Request, policy NetworkPolicy, supplied *http.Client, timeout time.Duration, resolve func(context.Context, string) ([]netip.Addr, error)) (*http.Response, error) {
	dialer := policyDialer{Policy: policy, Timeout: 4 * time.Second, Resolve: resolve}
	client := http.Client{Timeout: timeout}
	transport := newDiagnosticTransport(dialer, timeout)
	transport.DisableKeepAlives = true
	client.Transport = transport
	if supplied != nil {
		if supplied.Timeout > 0 && supplied.Timeout < timeout {
			client.Timeout = supplied.Timeout
		}
		switch original := supplied.Transport.(type) {
		case *http.Transport:
			if original.TLSClientConfig != nil {
				transport.TLSClientConfig = original.TLSClientConfig.Clone()
			}
		case nil:
		default:
			client.Transport = original
		}
	}
	check := func(r *http.Request) error {
		if r.URL.User != nil || r.URL.Scheme != "https" || r.URL.Hostname() == "" || r.URL.Fragment != "" {
			return fmt.Errorf("expected an HTTPS URL without credentials or fragment")
		}
		// Standard transports enforce policy at dial time for each hop. Avoid
		// leaking names to the system resolver for caller-supplied transports.
		host := normalizeDNSName(r.URL.Hostname())
		if !policy.AllowPrivate && inDNSZone(host, "localhost") {
			return errPrivateNetworkDestination
		}
		if _, err := netip.ParseAddr(host); err == nil || (client.Transport != transport && resolve != nil) {
			_, err = dialer.permittedAddresses(r.Context(), host)
			return err
		}
		return nil
	}
	if err := check(req); err != nil {
		return nil, err
	}
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if len(via) > 4 {
			return fmt.Errorf("too many HTTPS redirects")
		}
		next.Header.Del("Referer")
		return check(next)
	}
	req.Header.Set("User-Agent", productUserAgent())
	return client.Do(req)
}

type rangeParser struct {
	provider, source string
	ranges           map[netip.Prefix]CloudRangeMatch
}

func parseCloudRanges(data []byte, provider, source string) (map[netip.Prefix]CloudRangeMatch, error) {
	p := rangeParser{provider, source, map[netip.Prefix]CloudRangeMatch{}}
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(data) == 0 {
		return nil, fmt.Errorf("empty range feed")
	}
	if data[0] == '{' || data[0] == '[' {
		var root any
		if err := json.Unmarshal(data, &root); err != nil {
			return nil, err
		}
		p.walk(root, CloudRangeMatch{}, 0)
	} else if err := p.csv(data); err != nil {
		return nil, err
	}
	if len(p.ranges) == 0 {
		return nil, fmt.Errorf("no valid prefixes in %s feed", provider)
	}
	return p.ranges, nil
}

func (p *rangeParser) add(text string, m CloudRangeMatch) bool {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(text))
	if err != nil {
		return false
	}
	m.Prefix = prefix.Masked()
	if m.Provider == "" {
		m.Provider = p.provider
	}
	m.Source = p.source
	if m.ASN != "" {
		number, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(m.ASN)), "AS"), 10, 32)
		if err != nil {
			return false
		}
		if number == 0 {
			return true // AS0 denotes unrouted space.
		}
		m.ASN = fmt.Sprintf("AS%d", number)
	}
	old, ok := p.ranges[m.Prefix]
	if !ok || rangeServicePriority(m.Service) > rangeServicePriority(old.Service) {
		p.ranges[m.Prefix] = m
	}
	return true
}

func rangeServicePriority(service string) int {
	switch {
	case service == "":
		return 0
	case service == "AMAZON", strings.HasPrefix(service, "AzureCloud"):
		return 1
	default:
		return 2
	}
}

func rangeText(obj map[string]any, keys ...string) string {
	for _, key := range keys {
		switch v := obj[key].(type) {
		case string:
			if v != "" {
				return v
			}
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
	}
	return ""
}

func (p *rangeParser) walk(value any, m CloudRangeMatch, depth int) {
	if depth > 8 {
		return
	}
	switch v := value.(type) {
	case string:
		p.add(v, m)
	case []any:
		for _, item := range v {
			p.walk(item, m, depth+1)
		}
	case map[string]any:
		if provider := rangeText(v, "provider"); provider != "" {
			m.Provider = provider
		}
		if service := rangeText(v, "systemService", "service", "name"); service != "" {
			m.Service = service
		}
		if region := rangeText(v, "region", "scope"); region != "" {
			m.Region = region
		}
		if tags, ok := v["tags"].([]any); ok && len(tags) > 0 {
			m.Service = fmt.Sprint(tags[0])
		}
		if asn := rangeText(v, "asn"); asn != "" {
			m.ASN = asn
		}
		if name := rangeText(v, "as_name", "asName"); name != "" {
			m.ASName = name
		}
		if cidr := rangeText(v, "ip_prefix", "ipv6_prefix", "ipv4Prefix", "ipv6Prefix", "cidr", "prefix", "network"); cidr != "" {
			p.add(cidr, m)
		}
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			child := m
			switch v[key].(type) {
			case []any:
				if p.provider == "github" {
					child.Service = key
				}
			case map[string]any:
			default:
				continue
			}
			p.walk(v[key], child, depth+1)
		}
	}
}

func (p *rangeParser) csv(data []byte) error {
	reader := csv.NewReader(bytes.NewReader(data))
	reader.Comment = '#'
	reader.TrimLeadingSpace = true
	reader.FieldsPerRecord = -1
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if bytes.IndexByte(line, '\t') >= 0 {
			reader.Comma = '\t'
		}
		break
	}
	var header []string
	for {
		fields, err := reader.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if fields[0] == "" && len(fields) == 1 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if strings.EqualFold(fields[0], "cidr") || strings.EqualFold(fields[0], "prefix") {
			header = fields
			continue
		}
		var m CloudRangeMatch
		if header != nil {
			for i, key := range header {
				if i >= len(fields) {
					break
				}
				switch strings.ToLower(strings.TrimSpace(key)) {
				case "provider":
					m.Provider = fields[i]
				case "service":
					m.Service = fields[i]
				case "region":
					m.Region = fields[i]
				case "asn":
					m.ASN = fields[i]
				case "as_name":
					m.ASName = fields[i]
				}
			}
		} else if p.provider == "digitalocean" && len(fields) >= 3 {
			m.Region = fields[2]
			if m.Region == "" {
				m.Region = fields[1]
			}
		} else if len(fields) >= 3 {
			if _, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(fields[1]), "AS"), 10, 32); err == nil {
				m.ASN, m.ASName = fields[1], fields[2]
			} else {
				m.Service, m.Region = fields[1], fields[2]
			}
		}
		if !p.add(fields[0], m) {
			return fmt.Errorf("invalid range entry %q", fields[0])
		}
	}
}
