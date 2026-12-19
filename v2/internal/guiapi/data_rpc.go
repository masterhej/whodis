package guiapi

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Alex9001/whodis/v2"
)

const (
	maximumCloudRangeImportBytes = 64 << 20
	defaultCloudRefreshTimeout   = 2 * time.Minute
)

type dataStatusResult struct {
	Providers      []whodis.CloudRangeStatus `json:"providers"`
	AvailableFeeds []string                  `json:"available_feeds"`
}

type dataRefreshParams struct {
	Providers     []string              `json:"providers,omitempty"`
	NetworkPolicy *whodis.NetworkPolicy `json:"network_policy,omitempty"`
	Endpoints     map[string]string     `json:"endpoints,omitempty"`
	TimeoutMS     int                   `json:"timeout_ms,omitempty"`
}

type dataRefreshResult struct {
	Providers []whodis.CloudRangeStatus `json:"providers"`
	Warnings  []string                  `json:"warnings"`
}

type dataImportParams struct {
	Path     string `json:"path"`
	Provider string `json:"provider"`
}

// SetCloudRangeStore injects the shared cloud/CDN range dataset store. When
// unset, the server constructs the platform-default store lazily on first use.
func (server *Server) SetCloudRangeStore(store *whodis.CloudRangeStore) {
	server.stateMutex.Lock()
	server.cloudRangeStore = store
	server.stateMutex.Unlock()
}

func (server *Server) cloudRanges() *whodis.CloudRangeStore {
	server.stateMutex.Lock()
	defer server.stateMutex.Unlock()
	if server.cloudRangeStore == nil {
		server.cloudRangeStore = whodis.NewCloudRangeStore("")
	}
	return server.cloudRangeStore
}

func (server *Server) handleDataRPC(rpcRequest request) {
	switch rpcRequest.Method {
	case "data.status":
		server.writeResult(rpcRequest.ID, currentDataStatus(server.cloudRanges()))
	case "data.refresh":
		var params dataRefreshParams
		if err := decodeParams(rpcRequest.Params, &params); err != nil {
			server.writeError(rpcRequest.ID, -32602, err.Error(), nil)
			return
		}
		if params.TimeoutMS < 0 || params.TimeoutMS > int((10*time.Minute)/time.Millisecond) {
			server.writeError(rpcRequest.ID, -32602, "timeout_ms must be between 1 and 600000", nil)
			return
		}
		if err := validateCloudProviders(params.Providers); err != nil {
			server.writeError(rpcRequest.ID, -32602, err.Error(), nil)
			return
		}
		server.startDataRefresh(rpcRequest.ID, params)
	case "data.import":
		server.handleDataImport(rpcRequest.ID, rpcRequest.Params)
	default:
		server.writeError(rpcRequest.ID, -32601, "method not found", nil)
	}
}

var knownCloudRangeFeeds = []string{
	"aws",
	"cloudflare",
	"digitalocean",
	"fastly",
	"gcp",
	"github",
	"oracle",
}

func availableCloudRangeFeeds() []string {
	return append([]string(nil), knownCloudRangeFeeds...)
}

func currentDataStatus(store *whodis.CloudRangeStore) dataStatusResult {
	providers := cloudRangeStatus(store)
	feeds := availableCloudRangeFeeds()
	return dataStatusResult{Providers: providers, AvailableFeeds: feeds}
}

func cloudRangeStatus(store *whodis.CloudRangeStore) []whodis.CloudRangeStatus {
	providers := store.Status()
	if providers == nil {
		return []whodis.CloudRangeStatus{}
	}
	return providers
}

func validateCloudProviders(providers []string) error {
	available := availableCloudRangeFeeds()
	for _, provider := range providers {
		provider = strings.TrimSpace(provider)
		if provider == "" {
			return fmt.Errorf("provider names must be non-empty")
		}
		matched := false
		for _, feed := range available {
			if strings.EqualFold(feed, provider) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("unknown cloud range provider %q", provider)
		}
	}
	return nil
}

func (server *Server) startDataRefresh(id json.RawMessage, params dataRefreshParams) {
	timeout := defaultCloudRefreshTimeout
	if params.TimeoutMS > 0 {
		timeout = time.Duration(params.TimeoutMS) * time.Millisecond
	}
	server.startCancelable(id, func(ctx context.Context) {
		refreshContext, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		policy := whodis.NetworkPolicy{}
		if params.NetworkPolicy != nil {
			policy = *params.NetworkPolicy
		}
		store := server.cloudRanges()
		refreshErr := store.Refresh(refreshContext, params.Providers, whodis.CloudRangeRefreshOptions{
			NetworkPolicy: policy, HTTPClient: server.cloudRangeHTTPClient, Endpoints: params.Endpoints,
		})
		if err := refreshContext.Err(); err != nil {
			server.writeError(id, -32000, err.Error(), nil)
			return
		}
		warnings := []string{}
		if refreshErr != nil {
			warnings = append(warnings, refreshErr.Error())
		}
		server.writeResult(id, dataRefreshResult{Providers: cloudRangeStatus(store), Warnings: warnings})
	})
}

func (server *Server) handleDataImport(id json.RawMessage, payload json.RawMessage) {
	var params dataImportParams
	if err := decodeParams(payload, &params); err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	if err := validateCloudImportParams(params); err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	store := server.cloudRanges()
	if err := store.ImportFile(strings.TrimSpace(params.Path), strings.ToLower(strings.TrimSpace(params.Provider))); err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	server.writeResult(id, map[string]any{"providers": cloudRangeStatus(store)})
}

func validateCloudImportParams(params dataImportParams) error {
	path := strings.TrimSpace(params.Path)
	if path == "" || strings.ContainsRune(path, '\x00') {
		return fmt.Errorf("a safe import path is required")
	}
	if strings.TrimSpace(params.Provider) == "" {
		return fmt.Errorf("provider is required")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("could not inspect import file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("import path must be a regular file")
	}
	if info.Size() > maximumCloudRangeImportBytes {
		return fmt.Errorf("import file exceeds %d bytes", maximumCloudRangeImportBytes)
	}
	return nil
}
