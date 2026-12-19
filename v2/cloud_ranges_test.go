package whodis

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
)

func importRanges(t *testing.T, store *CloudRangeStore, provider, data string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ranges")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.ImportFile(path, provider); err != nil {
		t.Fatal(err)
	}
}

func TestCloudRangeImportAndLongestPrefix(t *testing.T) {
	dir := t.TempDir()
	store := NewCloudRangeStore(dir)
	for _, tc := range []struct{ provider, data, address, service, region string }{
		{"aws", `{"prefixes":[{"ip_prefix":"1.0.0.0/8","service":"EC2","region":"eu"}],"ipv6_prefixes":[{"ipv6_prefix":"2001:db8::/32"}]}`, "1.1.1.1", "EC2", "eu"},
		{"gcp", `{"prefixes":[{"ipv4Prefix":"1.2.0.0/16","service":"Compute","scope":"us"}]}`, "1.2.5.6", "Compute", "us"},
		{"azure", `{"values":[{"name":"Storage","properties":{"region":"westus","addressPrefixes":["1.2.3.0/24"]}}]}`, "1.2.3.4", "Storage", "westus"},
		{"cloudflare", `{"result":{"ipv6_cidrs":["2001:db8:1::/48"]}}`, "2001:db8:1::2", "", ""},
		{"fastly", `{"addresses":["3.0.0.0/8"]}`, "3.1.2.3", "", ""},
		{"github", `{"hooks":["4.0.0.0/8"]}`, "4.1.2.3", "hooks", ""},
		{"oracle", `{"regions":[{"region":"us","cidrs":[{"cidr":"5.0.0.0/8","tags":["OCI"]}]}]}`, "5.0.0.1", "OCI", "us"},
		{"digitalocean", "6.0.0.0/8,US,US-NY,New York,\n", "6.0.0.1", "", "US-NY"},
		{"generic", `[{"cidr":"7.0.0.0/8","service":"Example"}]`, "7.0.0.1", "Example", ""},
		{"tsv", "cidr\tservice\tregion\n8.0.0.0/8\tdns\tus", "8.8.8.8", "dns", "us"},
		{"text", "# comment\n9.0.0.0/8\n", "9.1.1.1", "", ""},
	} {
		importRanges(t, store, tc.provider, tc.data)
		m, ok := store.Lookup(netip.MustParseAddr(tc.address))
		if !ok || m.Provider != tc.provider || m.Service != tc.service || m.Region != tc.region {
			t.Errorf("%s: %#v", tc.provider, m)
		}
	}
	importRanges(t, store, "asn", "cidr,asn,as_name\n8.8.8.0/24,15169,Example")
	reopened := NewCloudRangeStore(dir)
	m, ok := reopened.Lookup(netip.MustParseAddr("8.8.8.8"))
	if !ok || m.ASN != "AS15169" || m.ASName != "Example" || len(reopened.Status()) != 12 {
		t.Fatal(m, reopened.Status())
	}
	if m, _ := reopened.Lookup(netip.MustParseAddr("1.2.3.4")); m.Provider != "azure" {
		t.Fatal(m)
	}
	if err := store.ImportFile("nonexistent", "../range"); err == nil {
		t.Fatal("accepted path traversal")
	}
}

func TestCloudRangeRefreshConditionalAndPrivatePolicy(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) > 1 {
			if r.Header.Get("If-None-Match") != `"v1"` {
				t.Error("missing ETag")
			}
			w.WriteHeader(304)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		fmt.Fprint(w, `{"addresses":["8.8.8.0/24"]}`)
	}))
	defer server.Close()
	opts := CloudRangeRefreshOptions{HTTPClient: server.Client(), Endpoints: map[string]string{"fastly": server.URL}}
	dir := t.TempDir()
	s := NewCloudRangeStore(dir)
	if err := s.Refresh(t.Context(), []string{"fastly"}, opts); err == nil || calls.Load() != 0 {
		t.Fatal(err, calls.Load())
	}
	opts.NetworkPolicy.AllowPrivate = true
	for range 2 {
		if err := s.Refresh(t.Context(), []string{"fastly"}, opts); err != nil {
			t.Fatal(err)
		}
		s = NewCloudRangeStore(dir)
	}
	if _, ok := s.Lookup(netip.MustParseAddr("8.8.8.8")); !ok || calls.Load() != 2 {
		t.Fatal(s.Status())
	}
	info, err := os.Stat(filepath.Join(dir, "fastly.ranges"))
	if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
}

func TestCloudRangeServicePriorityAndASNImports(t *testing.T) {
	store := NewCloudRangeStore(t.TempDir())
	importRanges(t, store, "azure", `{"values":[
		{"name":"AzureCloud.westus","properties":{"addressPrefixes":["1.2.3.0/24"]}},
		{"name":"Storage.westus","properties":{"systemService":"AzureStorage","region":"westus","addressPrefixes":["1.2.3.0/24"]}},
		{"name":"AzureCloud","properties":{"addressPrefixes":["1.2.3.0/24"]}},
		{"name":"AzureCloud.westus","properties":{"addressPrefixes":["1.2.3.0/24"]}},
		{"properties":{"addressPrefixes":["1.2.3.0/24"]}}
	]}`)
	if m, ok := store.Lookup(netip.MustParseAddr("1.2.3.4")); !ok || m.Service != "AzureStorage" || m.Region != "westus" {
		t.Fatal(m)
	}
	importRanges(t, store, "generic", `{"asn":64500,"as_name":"Parent","regions":[{"region":"us","prefixes":[{"cidr":"2.0.0.0/8"}]}]}`)
	if m, ok := store.Lookup(netip.MustParseAddr("2.1.2.3")); !ok || m.ASN != "AS64500" || m.ASName != "Parent" {
		t.Fatal(m)
	}
	importRanges(t, store, "asn", "# comment\n\n  # more\ncidr\tasn\tas_name\n3.0.0.0/8\tAS0\tUnrouted\n4.0.0.0/8\t64501\tRouted\n")
	if m, ok := store.Lookup(netip.MustParseAddr("3.1.2.3")); ok {
		t.Fatal(m)
	}
	if m, ok := store.Lookup(netip.MustParseAddr("4.1.2.3")); !ok || m.ASN != "AS64501" || m.ASName != "Routed" {
		t.Fatal(m)
	}
}

func TestCloudRangeRefreshHTTPSRedirects(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/feed":
			fmt.Fprint(w, "1.2.3.0/24,US,US-NY,New York,")
		case "/downgrade":
			http.Redirect(w, r, "http://"+r.Host+"/feed", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		default:
			http.Redirect(w, r, r.URL.Path[2:], http.StatusFound)
		}
	}))
	defer server.Close()
	store := NewCloudRangeStore(t.TempDir())
	for _, tc := range []struct {
		path     string
		requests int32
		wantErr  bool
	}{
		{"/a/b/c/d/feed", 5, false},
		{"/loop", 5, true},
		{"/downgrade", 1, true},
	} {
		calls.Store(0)
		opts := CloudRangeRefreshOptions{NetworkPolicy: NetworkPolicy{AllowPrivate: true, AllowInsecureHTTP: true},
			HTTPClient: server.Client(), Endpoints: map[string]string{"DigitalOcean": server.URL + tc.path}}
		err := store.Refresh(t.Context(), []string{"DIGITALOCEAN"}, opts)
		if (err != nil) != tc.wantErr || calls.Load() != tc.requests {
			t.Errorf("%s: calls=%d, err=%v", tc.path, calls.Load(), err)
		}
	}
	if m, ok := store.Lookup(netip.MustParseAddr("1.2.3.4")); !ok || m.Region != "US-NY" {
		t.Fatal(m)
	}
}

func TestCloudRangeRedirectRejectsPrivateAddress(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"https://127.0.0.1/feed"}}, Body: http.NoBody}, nil
	})}
	opts := CloudRangeRefreshOptions{HTTPClient: client, Endpoints: map[string]string{"test": "https://feed.test"}}
	if err := NewCloudRangeStore(t.TempDir()).Refresh(t.Context(), nil, opts); !diagnosticDestinationBlocked(err) || calls != 1 {
		t.Fatal(err, calls)
	}
}
