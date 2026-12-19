package whodis

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// BundleOptions controls evidence-bundle generation.
type BundleOptions struct {
	Redact bool
	Force  bool
}

// BundleFile records the content hash and exact byte size of one bundled file.
type BundleFile struct {
	Path   string `json:"path" yaml:"path"`
	SHA256 string `json:"sha256" yaml:"sha256"`
	Size   int64  `json:"size" yaml:"size"`
}

// BundleManifest is the machine-readable chain-of-custody manifest written as
// manifest.json. The manifest cannot hash itself, so Files covers report.json
// and every raw evidence file but not manifest.json.
type BundleManifest struct {
	CreatedAt     time.Time    `json:"created_at" yaml:"created_at"`
	WhodisVersion string       `json:"whodis_version" yaml:"whodis_version"`
	Redacted      bool         `json:"redacted" yaml:"redacted"`
	Files         []BundleFile `json:"files" yaml:"files"`
}

type evidenceBundleFile struct {
	path string
	data []byte
}

var (
	bundleEmailPattern = regexp.MustCompile(`(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b`)
	bundlePhonePattern = regexp.MustCompile(`(^\+[0-9][0-9 ()./-]{6,}[0-9]$)|(^[0-9]{3}[ .-][0-9]{3}[ .-][0-9]{4}$)`)
)

// RedactReport returns a privacy-redacted copy of report. Contact email,
// telephone, and postal-address fields are removed, raw registration sources
// are stripped, and private or local resolver endpoints are replaced while
// technical records and findings are preserved.
func RedactReport(report Report) Report {
	redacted := cloneReportForRedaction(report)
	if redacted.Registration != nil {
		redactRegistrationResult(redacted.Registration)
	}
	redactReportDNS(redacted.DNS)
	if redacted.Diagnosis != nil {
		redactReportDNS(redacted.Diagnosis.DNS)
		redactReportDNS(redacted.Diagnosis.Delegation)
	}
	redactFindingEvidence(redacted.Findings)
	if redacted.Diagnosis != nil {
		redactFindingEvidence(redacted.Diagnosis.Findings)
	}
	if redacted.Investigation != nil {
		redactFindingEvidence(redacted.Investigation.Findings)
		redactSecurityTXT(redacted.Investigation.SecurityTxt)
	}
	return redacted
}

// RedactBatchReport returns a privacy-redacted copy of batch without altering
// the input reports.
func RedactBatchReport(batch BatchReport) BatchReport {
	redacted := BatchReport{SchemaVersion: batch.SchemaVersion, Reports: make([]Report, len(batch.Reports))}
	for index, report := range batch.Reports {
		redacted.Reports[index] = RedactReport(report)
	}
	return redacted
}

func cloneReportForRedaction(report Report) Report {
	payload, err := json.Marshal(report)
	if err != nil {
		return report
	}
	var clone Report
	if err := json.Unmarshal(payload, &clone); err != nil {
		return report
	}
	return clone
}

func redactRegistrationResult(result *RegistrationResult) {
	redactRouteDecision(&result.Route)
	if result.FallbackFrom != nil {
		redactRouteDecision(result.FallbackFrom)
	}
	for index := range result.Sources {
		result.Sources[index].Raw = ""
		result.Sources[index].Port43 = ""
		if privateOrLocalEndpoint(result.Sources[index].Endpoint) {
			result.Sources[index].Endpoint = "[redacted]"
		}
	}
	redactEntities(result.Object.Entities)
	redactExtraContactFields(result.Object.Extras)
}

func redactRouteDecision(route *RouteDecision) {
	if route == nil {
		return
	}
	if privateOrLocalEndpoint(route.Endpoint) {
		route.Endpoint = "[redacted]"
	}
	for index := range route.Alternates {
		if privateOrLocalEndpoint(route.Alternates[index]) {
			route.Alternates[index] = "[redacted]"
		}
	}
}

func redactEntities(entities []Entity) {
	for index := range entities {
		entities[index].Email = ""
		entities[index].Phone = ""
		entities[index].Address = nil
		redactEntities(entities[index].Entities)
	}
}

func redactExtraContactFields(extras map[string][]string) {
	for rawKey, values := range extras {
		key := strings.ToLower(rawKey)
		contactKey := strings.Contains(key, "email") || strings.Contains(key, "mail") || strings.Contains(key, "phone") ||
			strings.Contains(key, "tel") || strings.Contains(key, "fax") || strings.Contains(key, "address") ||
			strings.Contains(key, "postal") || strings.Contains(key, "street")
		kept := make([]string, 0, len(values))
		for _, value := range values {
			if !contactKey && !contactValueIsPrivate(value) {
				kept = append(kept, value)
			}
		}
		if len(kept) == 0 {
			delete(extras, rawKey)
		} else {
			extras[rawKey] = kept
		}
	}
}

func contactValueIsPrivate(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "mailto:") || strings.HasPrefix(lower, "tel:") {
		return true
	}
	if bundleEmailPattern.MatchString(value) {
		return true
	}
	if strings.Contains(lower, "://") {
		return false
	}
	return bundlePhonePattern.MatchString(value)
}

func redactReportDNS(result *DNSOperationResult) {
	if result == nil {
		return
	}
	for index := range result.Messages {
		result.Messages[index].Raw = nil
		if privateOrLocalEndpoint(result.Messages[index].Resolver) {
			result.Messages[index].Resolver = "[redacted]"
		}
		if privateOrLocalEndpoint(result.Messages[index].Server) {
			result.Messages[index].Server = "[redacted]"
		}
	}
	for index := range result.Differences {
		if privateOrLocalEndpoint(result.Differences[index].Resolver) {
			result.Differences[index].Resolver = "[redacted]"
		}
	}
	for index := range result.ConsensusGroups {
		for resolverIndex := range result.ConsensusGroups[index].Resolvers {
			if privateOrLocalEndpoint(result.ConsensusGroups[index].Resolvers[resolverIndex]) {
				result.ConsensusGroups[index].Resolvers[resolverIndex] = "[redacted]"
			}
		}
	}
	for index := range result.Trace {
		if privateOrLocalEndpoint(result.Trace[index].Server) {
			result.Trace[index].Server = "[redacted]"
		}
	}
	for index := range result.Remote {
		result.Remote[index].Raw = ""
		if privateOrLocalEndpoint(result.Remote[index].Resolver) {
			result.Remote[index].Resolver = "[redacted]"
		}
	}
}

func redactFindingEvidence(findings []Finding) {
	for findingIndex := range findings {
		for key, value := range findings[findingIndex].Evidence {
			if contactValueIsPrivate(value) {
				findings[findingIndex].Evidence[key] = ""
			}
		}
	}
}

func redactSecurityTXT(profile *SecurityTxtProfile) {
	if profile == nil {
		return
	}
	kept := profile.Contact[:0]
	for _, contact := range profile.Contact {
		if !contactValueIsPrivate(contact) {
			kept = append(kept, contact)
		}
	}
	if len(kept) == 0 {
		profile.Contact = nil
	} else {
		profile.Contact = append([]string(nil), kept...)
	}
}

func privateOrLocalEndpoint(value string) bool {
	host := endpointHost(value)
	if host == "" {
		return false
	}
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") || strings.HasSuffix(lower, ".local") ||
		strings.HasSuffix(lower, ".internal") || strings.HasSuffix(lower, ".lan") || strings.HasSuffix(lower, ".home.arpa") {
		return true
	}
	address, err := netip.ParseAddr(lower)
	if err != nil {
		return false
	}
	address = address.Unmap()
	if address.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(address) {
		return true
	}
	return address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsUnspecified()
}

func endpointHost(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil {
			return ""
		}
		return strings.Trim(parsed.Hostname(), "[]")
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		return strings.Trim(host, "[]")
	}
	if strings.Count(value, ":") == 1 {
		if host, _, err := net.SplitHostPort(value); err == nil {
			return strings.Trim(host, "[]")
		}
	}
	return strings.Trim(value, "[]")
}

// WriteEvidenceBundle writes report.json, optional raw evidence files, and a
// SHA-256 manifest either to a directory or, when destination ends in .zip, to
// a ZIP archive. Existing non-empty directories and existing archives are
// refused unless opts.Force is set.
func WriteEvidenceBundle(destination string, batch BatchReport, opts BundleOptions) (BundleManifest, error) {
	if strings.TrimSpace(destination) == "" {
		return BundleManifest{}, fmt.Errorf("evidence bundle destination is required")
	}
	bundleBatch := batch
	if opts.Redact {
		bundleBatch = RedactBatchReport(batch)
	}
	files, err := evidenceFiles(bundleBatch, batch, opts.Redact)
	if err != nil {
		return BundleManifest{}, err
	}
	manifest := BundleManifest{CreatedAt: time.Now().UTC(), WhodisVersion: productVersion(), Redacted: opts.Redact, Files: bundleChecksums(files)}
	manifestPayload, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return BundleManifest{}, fmt.Errorf("could not encode evidence manifest: %w", err)
	}
	manifestPayload = append(manifestPayload, '\n')
	files = append(files, evidenceBundleFile{path: "manifest.json", data: manifestPayload})
	if strings.EqualFold(filepath.Ext(destination), ".zip") {
		err = writeEvidenceZip(destination, files, opts.Force)
	} else {
		err = writeEvidenceDirectory(destination, files, opts.Force)
	}
	if err != nil {
		return BundleManifest{}, err
	}
	return manifest, nil
}

func evidenceFiles(bundleBatch, original BatchReport, redact bool) ([]evidenceBundleFile, error) {
	reportPayload, err := json.MarshalIndent(bundleBatch, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("could not encode evidence report: %w", err)
	}
	reportPayload = append(reportPayload, '\n')
	files := []evidenceBundleFile{{path: "report.json", data: reportPayload}}
	if redact {
		return files, nil
	}
	for _, report := range original.Reports {
		if report.Registration == nil {
			continue
		}
		for _, source := range report.Registration.Sources {
			if source.Raw == "" {
				continue
			}
			name := evidenceRawName(len(files)-1, source)
			files = append(files, evidenceBundleFile{path: "raw/" + name, data: []byte(source.Raw)})
		}
	}
	return files, nil
}

func evidenceRawName(index int, source Source) string {
	authority := strings.TrimSpace(source.Authority)
	if authority == "" {
		authority = endpointHost(source.Endpoint)
	}
	if authority == "" {
		authority = source.Endpoint
	}
	protocol := sanitizeBundleName(strings.ToLower(string(source.Protocol)))
	if protocol == "" {
		protocol = "source"
	}
	authority = sanitizeBundleName(authority)
	if authority == "" {
		authority = "authority"
	}
	return fmt.Sprintf("%d-%s-%s.txt", index, protocol, authority)
}

func sanitizeBundleName(value string) string {
	var builder strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(value)) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '-' || r == '_' {
			builder.WriteRune(r)
		} else {
			builder.WriteByte('-')
		}
	}
	result := strings.Trim(builder.String(), "-.")
	if len(result) > 80 {
		result = strings.Trim(result[:80], "-.")
	}
	return result
}

func bundleChecksums(files []evidenceBundleFile) []BundleFile {
	manifestFiles := make([]BundleFile, len(files))
	for index, file := range files {
		sum := sha256.Sum256(file.data)
		manifestFiles[index] = BundleFile{Path: file.path, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(file.data))}
	}
	return manifestFiles
}

func writeEvidenceDirectory(destination string, files []evidenceBundleFile, force bool) error {
	info, err := os.Lstat(destination)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("could not inspect evidence destination %s: %w", destination, err)
	}
	if info != nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("evidence destination %s exists and is not a directory", destination)
		}
		empty, err := directoryIsEmpty(destination)
		if err != nil {
			return err
		}
		if !empty && !force {
			return fmt.Errorf("evidence destination %s is not empty (use --force to overwrite bundle files)", destination)
		}
		if force {
			if err := os.RemoveAll(filepath.Join(destination, "raw")); err != nil {
				return fmt.Errorf("could not remove stale raw evidence from %s: %w", destination, err)
			}
		}
	}
	if err := os.MkdirAll(destination, 0o700); err != nil {
		return fmt.Errorf("could not create evidence destination %s: %w", destination, err)
	}
	for _, file := range files {
		path := filepath.Join(destination, filepath.FromSlash(file.path))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fmt.Errorf("could not create evidence directory %s: %w", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, file.data, 0o600); err != nil {
			return fmt.Errorf("could not write evidence file %s: %w", path, err)
		}
	}
	return nil
}

func directoryIsEmpty(path string) (bool, error) {
	directory, err := os.Open(path) // #nosec G304 -- path is the explicit evidence bundle destination.
	if err != nil {
		return false, fmt.Errorf("could not open evidence destination %s: %w", path, err)
	}
	defer directory.Close()
	_, err = directory.Readdirnames(1)
	if errors.Is(err, io.EOF) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("could not inspect evidence destination %s: %w", path, err)
	}
	return false, nil
}

func writeEvidenceZip(destination string, files []evidenceBundleFile, force bool) error {
	info, err := os.Lstat(destination)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("could not inspect evidence destination %s: %w", destination, err)
	}
	if info != nil && !force {
		return fmt.Errorf("evidence destination %s exists (use --force to replace it)", destination)
	}
	if info != nil && info.IsDir() {
		return fmt.Errorf("evidence destination %s is a directory", destination)
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return fmt.Errorf("could not create evidence directory %s: %w", filepath.Dir(destination), err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(destination), ".whodis-bundle-*.zip")
	if err != nil {
		return fmt.Errorf("could not create temporary evidence archive: %w", err)
	}
	temporaryPath := temporary.Name()
	completed := false
	defer func() {
		_ = temporary.Close()
		if !completed {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := writeEvidenceZipContents(temporary, files); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("could not close evidence archive: %w", err)
	}
	if info != nil && force {
		if err := os.Remove(destination); err != nil {
			return fmt.Errorf("could not replace evidence archive %s: %w", destination, err)
		}
	}
	if err := os.Rename(temporaryPath, destination); err != nil {
		return fmt.Errorf("could not finalize evidence archive %s: %w", destination, err)
	}
	completed = true
	return nil
}

func writeEvidenceZipContents(writer io.Writer, files []evidenceBundleFile) error {
	archive := zip.NewWriter(writer)
	for _, file := range files {
		entry, err := archive.Create(file.path)
		if err != nil {
			_ = archive.Close()
			return fmt.Errorf("could not create evidence archive entry %s: %w", file.path, err)
		}
		if _, err := io.Copy(entry, bytes.NewReader(file.data)); err != nil {
			_ = archive.Close()
			return fmt.Errorf("could not write evidence archive entry %s: %w", file.path, err)
		}
	}
	if err := archive.Close(); err != nil {
		return fmt.Errorf("could not finalize evidence archive: %w", err)
	}
	return nil
}
