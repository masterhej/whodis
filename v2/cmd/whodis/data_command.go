package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Alex9001/whodis/v2"
)

var cloudRangeProviderName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

type cloudRangeCacheStatus struct {
	CacheDir  string                    `json:"cache_dir" yaml:"cache_dir"`
	Providers []whodis.CloudRangeStatus `json:"providers" yaml:"providers"`
}

func runDataCommand(args []string, stdout, stderr io.Writer, runtime cliRuntime) int {
	if len(args) == 0 {
		printDataUsage(stderr)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		printDataUsage(stdout)
		return 0
	case "status":
		return runDataStatus(args[1:], stdout, stderr, runtime)
	case "refresh":
		return runDataRefresh(args[1:], stdout, stderr, runtime)
	case "import":
		return runDataImport(args[1:], stdout, stderr, runtime)
	default:
		fmt.Fprintf(stderr, "whodis: unknown data command %q\n", args[0])
		printDataUsage(stderr)
		return 2
	}
}

func cloudRangeCacheDirectory(runtime cliRuntime) (string, error) {
	if override := strings.TrimSpace(runtimeGetenv(runtime, "WHODIS_CACHE_DIR")); override != "" {
		return filepath.Join(override, "cloud-ranges"), nil
	}
	if runtime.userCacheDir != nil {
		base, err := runtime.userCacheDir()
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(base) == "" {
			return "", fmt.Errorf("user cache directory is empty")
		}
		return filepath.Join(base, "whodis", "cloud-ranges"), nil
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "whodis", "cloud-ranges"), nil
}

func newCloudRangeStoreForCLI(runtime cliRuntime) (*whodis.CloudRangeStore, string, error) {
	directory, err := cloudRangeCacheDirectory(runtime)
	if err != nil {
		return nil, "", fmt.Errorf("cloud range cache directory unavailable: %w", err)
	}
	return whodis.NewCloudRangeStore(directory), directory, nil
}

func runDataStatus(args []string, stdout, stderr io.Writer, runtime cliRuntime) int {
	asJSON := false
	for _, arg := range args {
		switch arg {
		case "--json":
			asJSON = true
		case "-h", "--help":
			printDataUsage(stdout)
			return 0
		default:
			fmt.Fprintf(stderr, "whodis: unknown data status option %s\n", arg)
			return 2
		}
	}
	store, directory, err := newCloudRangeStoreForCLI(runtime)
	if err != nil {
		fmt.Fprintln(stderr, "whodis:", err)
		return 1
	}
	providers := store.Status()
	if providers == nil {
		providers = []whodis.CloudRangeStatus{}
	}
	status := cloudRangeCacheStatus{CacheDir: directory, Providers: providers}
	if asJSON {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(status); err != nil {
			fmt.Fprintln(stderr, "whodis: could not render data status:", err)
			return 1
		}
		return 0
	}
	fmt.Fprintln(stdout, "cache:", status.CacheDir)
	if len(status.Providers) == 0 {
		fmt.Fprintln(stdout, "cloud-ranges: no local data")
		return 0
	}
	for _, provider := range status.Providers {
		fmt.Fprintf(stdout, "%s: prefixes=%d source=%s updated=%s\n", provider.Provider, provider.Count, provider.Source, provider.Updated.UTC().Format(time.RFC3339))
	}
	return 0
}

func runDataRefresh(args []string, stdout, stderr io.Writer, runtime cliRuntime) int {
	var providerValues []string
	allowPrivate := false
	for index := 0; index < len(args); index++ {
		arg := args[index]
		name, inline, hasInline := strings.Cut(arg, "=")
		switch name {
		case "cloud-ranges":
			if hasInline {
				fmt.Fprintf(stderr, "whodis: unknown data refresh argument %q\n", arg)
				return 2
			}
		case "--allow-private":
			if hasInline {
				fmt.Fprintln(stderr, "whodis: --allow-private does not take a value")
				return 2
			}
			allowPrivate = true
		case "--provider":
			value := inline
			if !hasInline {
				if index+1 >= len(args) {
					fmt.Fprintln(stderr, "whodis: --provider requires a value")
					return 2
				}
				index++
				value = args[index]
			}
			providerValues = append(providerValues, splitCommaValuesPreservingEndpoints(value)...)
		case "-h", "--help":
			printDataUsage(stdout)
			return 0
		default:
			fmt.Fprintf(stderr, "whodis: unknown data refresh argument %q\n", arg)
			return 2
		}
	}
	store, _, err := newCloudRangeStoreForCLI(runtime)
	if err != nil {
		fmt.Fprintln(stderr, "whodis:", err)
		return 1
	}
	providers, endpoints, err := cloudProviderSelection(providerValues, runtime)
	if err != nil {
		fmt.Fprintln(stderr, "whodis:", err)
		return 2
	}
	ctx, stop := runtime.commandContext()
	defer stop()
	refreshCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	options := whodis.CloudRangeRefreshOptions{
		NetworkPolicy: whodis.NetworkPolicy{AllowPrivate: allowPrivate},
		HTTPClient:    runtime.httpClient,
		Endpoints:     endpoints,
	}
	if err := store.Refresh(refreshCtx, providers, options); err != nil {
		fmt.Fprintln(stderr, "whodis: cloud range refresh failed:", err)
		return 1
	}
	if len(providers) == 0 {
		fmt.Fprintln(stdout, "refreshed cloud ranges")
	} else {
		fmt.Fprintln(stdout, "refreshed cloud ranges:", strings.Join(providers, ","))
	}
	return 0
}

func splitCommaValuesPreservingEndpoints(value string) []string {
	var result []string
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			result = append(result, part)
		}
	}
	return result
}

func cloudProviderSelection(values []string, runtime cliRuntime) ([]string, map[string]string, error) {
	endpoints := cloudEndpointOverrides(runtime)
	var providers []string
	for _, value := range values {
		provider, endpoint, hasEndpoint := strings.Cut(value, "=")
		provider = strings.ToLower(strings.TrimSpace(provider))
		if !cloudRangeProviderName.MatchString(provider) {
			return nil, nil, fmt.Errorf("invalid cloud range provider %q", provider)
		}
		providers = appendUniqueString(providers, provider)
		if hasEndpoint {
			endpoint = strings.TrimSpace(endpoint)
			if endpoint == "" {
				return nil, nil, fmt.Errorf("cloud range endpoint for %s is empty", provider)
			}
			endpoints[provider] = endpoint
		}
	}
	return providers, endpoints, nil
}

func cloudEndpointOverrides(runtime cliRuntime) map[string]string {
	endpoints := make(map[string]string)
	if combined := strings.TrimSpace(runtimeGetenv(runtime, "WHODIS_CLOUD_RANGE_ENDPOINTS")); combined != "" {
		for _, part := range strings.Split(combined, ",") {
			provider, endpoint, ok := strings.Cut(strings.TrimSpace(part), "=")
			provider = strings.ToLower(strings.TrimSpace(provider))
			if ok && provider != "" && strings.TrimSpace(endpoint) != "" {
				endpoints[provider] = strings.TrimSpace(endpoint)
			}
		}
	}
	for _, provider := range []string{"aws", "azure", "gcp", "google", "cloudflare", "fastly", "oracle", "github", "digitalocean", "akamai"} {
		key := "WHODIS_CLOUD_RANGE_ENDPOINT_" + strings.ToUpper(provider)
		if endpoint := strings.TrimSpace(runtimeGetenv(runtime, key)); endpoint != "" {
			endpoints[provider] = endpoint
		}
	}
	return endpoints
}

func appendUniqueString(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func runDataImport(args []string, stdout, stderr io.Writer, runtime cliRuntime) int {
	var file, provider string
	for index := 0; index < len(args); index++ {
		arg := args[index]
		name, inline, hasInline := strings.Cut(arg, "=")
		switch name {
		case "--provider":
			if hasInline {
				provider = inline
			} else if index+1 < len(args) {
				index++
				provider = args[index]
			} else {
				fmt.Fprintln(stderr, "whodis: --provider requires a value")
				return 2
			}
		case "-h", "--help":
			printDataUsage(stdout)
			return 0
		default:
			if strings.HasPrefix(arg, "-") {
				fmt.Fprintf(stderr, "whodis: unknown data import option %s\n", arg)
				return 2
			}
			if file != "" {
				fmt.Fprintln(stderr, "whodis: data import accepts exactly one file")
				return 2
			}
			file = arg
		}
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	if file == "" || provider == "" {
		fmt.Fprintln(stderr, "whodis: usage: whodis data import <file> --provider <name>")
		return 2
	}
	if !cloudRangeProviderName.MatchString(provider) {
		fmt.Fprintf(stderr, "whodis: invalid cloud range provider %q\n", provider)
		return 2
	}
	store, _, err := newCloudRangeStoreForCLI(runtime)
	if err != nil {
		fmt.Fprintln(stderr, "whodis:", err)
		return 1
	}
	if err := store.ImportFile(file, provider); err != nil {
		fmt.Fprintln(stderr, "whodis: cloud range import failed:", err)
		return 1
	}
	fmt.Fprintf(stdout, "imported %s cloud ranges from %s\n", provider, file)
	return 0
}

func printDataUsage(writer io.Writer) {
	fmt.Fprint(writer, `Usage:
  whodis data status [--json]
  whodis data refresh [cloud-ranges] [--provider a[,b]] [--allow-private]
  whodis data import <file> --provider <name>

Manually manages local cloud/CDN IP range data. Range enrichment is opt-in and
is off unless --cloud-ranges or the cloud-ranges configuration preference is on.
A provider may be written as name=https-endpoint in scripts/tests. Environment
overrides: WHODIS_CACHE_DIR, WHODIS_CLOUD_RANGE_ENDPOINTS, and
WHODIS_CLOUD_RANGE_ENDPOINT_<PROVIDER>.
`)
}
