package whodis

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestQueryGlobalpingUsesExplicitEndpointAndReturnsStructuredAnswers(t *testing.T) {
	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		if request.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("Authorization = %q", request.Header.Get("Authorization"))
		}
		response := &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: make(http.Header)}
		switch request.Method + " " + request.URL.Path {
		case "POST /v1/measurements":
			var payload struct {
				Target             string `json:"target"`
				Limit              int    `json:"limit"`
				MeasurementOptions struct {
					Query struct {
						Type string `json:"type"`
					} `json:"query"`
				} `json:"measurementOptions"`
			}
			if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
				t.Error(err)
			}
			if payload.Target != "example.test" || payload.Limit != 2 || payload.MeasurementOptions.Query.Type != "A" {
				t.Errorf("payload = %#v", payload)
			}
			response.Body = io.NopCloser(strings.NewReader(`{"id":"measurement-1"}`))
		case "GET /v1/measurements/measurement-1":
			response.Body = io.NopCloser(strings.NewReader(`{"status":"finished","results":[{"probe":{"id":"probe-1","city":"Seattle","country":"US","network":"ExampleNet"},"result":{"statusCode":"NOERROR","resolver":"192.0.2.53","answers":[{"name":"example.test.","type":"A","ttl":300,"value":"192.0.2.1"}],"timings":{"total":12.5}}}]}`))
		default:
			response.StatusCode, response.Status = http.StatusNotFound, "404 Not Found"
			response.Body = io.NopCloser(strings.NewReader("not found"))
		}
		return response, nil
	})}

	measurements, err := queryGlobalping(context.Background(), "example.test", []uint16{mdns.TypeA}, DNSOptions{
		GlobalpingEndpoint: "https://globalping.test/v1", GlobalpingLimit: 2, GlobalpingToken: "test-token", GlobalpingHTTPClient: client,
	})
	if err != nil {
		t.Fatal(err)
	}
	if requests != 2 || len(measurements) != 1 || measurements[0].Location != "Seattle, US, ExampleNet" || measurements[0].Rcode != "NOERROR" || len(measurements[0].Answers) != 1 || measurements[0].Answers[0].Value != "192.0.2.1" {
		t.Fatalf("measurements = %#v (requests %d)", measurements, requests)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

func TestGlobalpingTokenRedirectPolicy(t *testing.T) {
	destinations := []struct {
		dest    string
		allowed bool
	}{
		{dest: "https://else.test/next", allowed: false},
		{dest: "https://sub.globalping.test/next", allowed: false},
		{dest: "https://globalping.test:444/next", allowed: false},
		{dest: "http://globalping.test/next", allowed: false},
		{dest: "https://globalping.test/next", allowed: true},
		{dest: "https://globalping.test:443/next", allowed: true},
	}
	for _, tc := range destinations {
		calls := 0
		client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return &http.Response{
					StatusCode: http.StatusTemporaryRedirect,
					Header:     http.Header{"Location": {tc.dest}},
					Body:       http.NoBody,
				}, nil
			}
			if request.Header.Get("Authorization") != "Bearer test-token" {
				t.Errorf("dest %s: same-origin Authorization header missing", tc.dest)
			}
			if calls == 2 {
				return &http.Response{
					StatusCode: http.StatusOK,
					Status:     "200 OK",
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"id":"measurement-1"}`)),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"status":"finished","results":[]}`)),
			}, nil
		})}

		_, err := queryGlobalping(context.Background(), "example.test", []uint16{mdns.TypeA}, DNSOptions{
			GlobalpingEndpoint:   "https://globalping.test/v1",
			GlobalpingToken:      "test-token",
			GlobalpingHTTPClient: client,
		})
		if (err == nil) != tc.allowed {
			t.Fatalf("dest %s: err = %v, allowed = %v", tc.dest, err, tc.allowed)
		}
		if tc.allowed && calls != 3 {
			t.Fatalf("dest %s: calls = %d, want 3", tc.dest, calls)
		}
		if !tc.allowed && calls != 1 {
			t.Fatalf("dest %s: calls = %d, want 1", tc.dest, calls)
		}
		if client.CheckRedirect != nil {
			t.Fatalf("dest %s: caller HTTP client CheckRedirect was mutated", tc.dest)
		}
	}

	loopCalls := 0
	loopClient := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		loopCalls++
		return &http.Response{
			StatusCode: http.StatusTemporaryRedirect,
			Header:     http.Header{"Location": {"https://globalping.test/loop"}},
			Body:       http.NoBody,
		}, nil
	})}
	if _, err := queryGlobalping(context.Background(), "example.test", []uint16{mdns.TypeA}, DNSOptions{
		GlobalpingEndpoint:   "https://globalping.test/v1",
		GlobalpingToken:      "test-token",
		GlobalpingHTTPClient: loopClient,
	}); err == nil || loopCalls != maximumGlobalpingRedirects {
		t.Fatalf("redirect loop: calls = %d, err = %v", loopCalls, err)
	}
}

func TestQueryGlobalpingValidatesEndpoint(t *testing.T) {
	called := false
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		called = true
		return nil, errors.New("unexpected network call")
	})}
	invalid := []string{
		"http://globalping.test/v1",
		"ftp://globalping.test/v1",
		"https:///v1",
		"https://user:pass@globalping.test/v1",
		"https://globalping.test/v1?x=1",
		"https://globalping.test/v1#frag",
		"://bad",
	}
	for _, endpoint := range invalid {
		_, err := queryGlobalping(context.Background(), "example.test", []uint16{mdns.TypeA}, DNSOptions{
			GlobalpingEndpoint:   endpoint,
			GlobalpingHTTPClient: client,
		})
		var lookupErr *LookupError
		if !errors.As(err, &lookupErr) || lookupErr.Kind != ErrorInvalidInput {
			t.Fatalf("endpoint %q: err = %v, want ErrorInvalidInput", endpoint, err)
		}
	}
	if called {
		t.Fatal("invalid Globalping endpoint made an HTTP request")
	}
}

func TestDiagnoseExplicitRemoteProbes(t *testing.T) {
	var posted atomic.Int32
	allStarted := make(chan struct{})
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("missing auth")
		}
		body := `{"status":"finished","results":[{"probe":{"id":5},"result":{"rawOutput":"sample","statusCode":200,"stats":{"avg":12.5}}}]}`
		if r.Method == "POST" {
			var request struct{ Type, Target string }
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.Target != "example.test" {
				t.Error(err, request)
			}
			if posted.Add(1) == 3 {
				close(allStarted)
			}
			select {
			case <-allStarted:
			case <-time.After(2 * time.Second):
				return nil, errors.New("protocol probes did not start concurrently")
			}
			body = `{"id":"` + request.Type + `"}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	options := DiagnoseOptions{DNS: DNSOptions{GlobalpingEndpoint: "https://probe.test", GlobalpingToken: "test-token", GlobalpingHTTPClient: client, Resolvers: []string{"fixture"}}}
	provider := newNativeDiagnoseProvider(investigationDNSFixture{records: []DNSRecord{{Name: "example.test", Type: "MX", Value: "0 ."}}}, NetworkPolicy{}, nil)
	first, err := provider.Diagnose(t.Context(), "example.test", options)
	if err != nil || posted.Load() != 0 || len(first.RemoteProbes) != 0 || !first.NullMX || !hasFinding(first.Findings, "mail.null_mx") {
		t.Fatal(err, first)
	}
	options.Remote = true
	second, err := provider.Diagnose(t.Context(), "example.test", options)
	if err != nil || posted.Load() != 3 || len(second.RemoteProbes) != 3 {
		t.Fatal(err, posted.Load(), second)
	}
	for i, kind := range []string{"http", "ping", "mtr"} {
		p := second.RemoteProbes[i]
		if p.Type != kind || p.MeasurementID != kind || p.Probe != "5" || p.Raw != "sample" {
			t.Error(p)
		}
		if kind != "http" && p.Duration != 12500*time.Microsecond {
			t.Error(p)
		}
	}
}
