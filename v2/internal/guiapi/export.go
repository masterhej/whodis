package guiapi

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"strings"

	"github.com/Alex9001/whodis/v2"
)

var defaultBatchFields = []whodis.ProjectionField{
	whodis.FieldExpiration,
	whodis.FieldRegistrar,
	whodis.FieldProtocol,
}

func renderExport(batch whodis.BatchResult, params exportParams) (exportResult, error) {
	format := strings.ToLower(strings.TrimSpace(params.Format))
	if params.PrivacyRedact && format == "raw" {
		return exportResult{}, fmt.Errorf("raw export is unavailable when privacy_redact is true")
	}
	if params.PrivacyRedact {
		var err error
		batch, err = privacyRedactedCopy(batch)
		if err != nil {
			return exportResult{}, fmt.Errorf("could not prepare private export: %w", err)
		}
	}
	fields, err := exportFields(params.Fields)
	if err != nil {
		return exportResult{}, err
	}
	var output bytes.Buffer
	switch format {
	case "json":
		err = whodis.RenderBatch(&output, batch, whodis.FormatJSON, whodis.BatchRenderOptions{})
		return exportResult{Content: output.String(), MIME: "application/json", Extension: "json"}, err
	case "plain", "txt":
		err = whodis.RenderBatch(&output, batch, whodis.FormatPlain, whodis.BatchRenderOptions{})
		return exportResult{Content: output.String(), MIME: "text/plain", Extension: "txt"}, err
	case "tsv":
		err = renderCSV(&output, batch, fields, '\t')
		return exportResult{Content: output.String(), MIME: "text/tab-separated-values", Extension: "tsv"}, err
	case "csv":
		err = renderCSV(&output, batch, fields, ',')
		return exportResult{Content: output.String(), MIME: "text/csv", Extension: "csv"}, err
	case "raw":
		err = whodis.RenderBatch(&output, batch, whodis.FormatRaw, whodis.BatchRenderOptions{})
		return exportResult{Content: output.String(), MIME: "text/plain", Extension: "txt"}, err
	default:
		return exportResult{}, fmt.Errorf("unsupported export format %q", params.Format)
	}
}

func renderReportExport(batch whodis.BatchReport, params exportParams) (exportResult, error) {
	format := strings.ToLower(strings.TrimSpace(params.Format))
	if params.PrivacyRedact && format == "raw" {
		return exportResult{}, fmt.Errorf("raw export is unavailable when privacy_redact is true")
	}
	if params.PrivacyRedact {
		var err error
		batch, err = privacyRedactedCopy(batch)
		if err != nil {
			return exportResult{}, fmt.Errorf("could not prepare private export: %w", err)
		}
	}
	var output bytes.Buffer
	var renderFormat whodis.Format
	mime, extension := "text/plain", "txt"
	switch format {
	case "json":
		renderFormat, mime, extension = whodis.FormatJSON, "application/json", "json"
	case "yaml", "yml":
		renderFormat, mime, extension = whodis.FormatYAML, "application/yaml", "yaml"
	case "ndjson", "jsonl":
		renderFormat, mime, extension = whodis.FormatNDJSON, "application/x-ndjson", "ndjson"
	case "markdown", "md":
		renderFormat, mime, extension = whodis.FormatMarkdown, "text/markdown", "md"
	case "plain", "txt":
		renderFormat = whodis.FormatPlain
	case "raw":
		renderFormat = whodis.FormatRaw
	case "csv":
		err := renderReportCSV(&output, batch, ',')
		return exportResult{Content: output.String(), MIME: "text/csv", Extension: "csv"}, err
	case "tsv":
		err := renderReportCSV(&output, batch, '\t')
		return exportResult{Content: output.String(), MIME: "text/tab-separated-values", Extension: "tsv"}, err
	default:
		return exportResult{}, fmt.Errorf("unsupported report export format %q", params.Format)
	}
	err := whodis.RenderBatchReport(&output, batch, renderFormat, whodis.RenderOptions{})
	return exportResult{Content: output.String(), MIME: mime, Extension: extension}, err
}

func renderReportCSV(output *bytes.Buffer, batch whodis.BatchReport, comma rune) error {
	writer := csv.NewWriter(output)
	writer.Comma = comma
	if err := writer.Write(whodis.ReportCSVHeader()); err != nil {
		return err
	}
	for _, report := range batch.Reports {
		if err := writeSpreadsheetRow(writer, whodis.ReportCSVRow(report)); err != nil {
			return err
		}
	}
	writer.Flush()
	return writer.Error()
}

func exportFields(values []string) ([]whodis.ProjectionField, error) {
	if len(values) == 0 {
		return append([]whodis.ProjectionField(nil), defaultBatchFields...), nil
	}
	fields := make([]whodis.ProjectionField, 0, len(values))
	for _, value := range values {
		field, err := whodis.ParseProjectionField(value)
		if err != nil {
			return nil, err
		}
		fields = append(fields, field)
	}
	return fields, nil
}

func renderCSV(output *bytes.Buffer, batch whodis.BatchResult, fields []whodis.ProjectionField, comma rune) error {
	writer := csv.NewWriter(output)
	writer.Comma = comma
	headers := []string{"TARGET"}
	for _, field := range fields {
		headers = append(headers, strings.ToUpper(string(field)))
	}
	headers = append(headers, "ERROR")
	if err := writer.Write(headers); err != nil {
		return err
	}
	for _, batchItem := range batch.Items {
		row := []string{batchItem.Input}
		for _, field := range fields {
			values := []string(nil)
			if batchItem.Result != nil {
				values = projectionValues(*batchItem.Result, field)
			}
			row = append(row, strings.Join(values, "; "))
		}
		errorText := ""
		if batchItem.Error != nil {
			errorText = string(batchItem.Error.Kind) + ": " + batchItem.Error.Message
		}
		row = append(row, errorText)
		if err := writeSpreadsheetRow(writer, row); err != nil {
			return err
		}
	}
	writer.Flush()
	return writer.Error()
}

func writeSpreadsheetRow(writer *csv.Writer, cells []string) error {
	for index, cell := range cells {
		if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
			cells[index] = "'" + cell
		}
	}
	return writer.Write(cells)
}

func projectionValues(result whodis.LookupResult, field whodis.ProjectionField) []string {
	switch field {
	case whodis.FieldExpiration:
		return eventValues(result.Object.Events, "expiration", "expiry", "expires")
	case whodis.FieldRegistration:
		return eventValues(result.Object.Events, "registration", "registered", "creation", "created")
	case whodis.FieldUpdated:
		return eventValues(result.Object.Events, "last changed", "last update", "updated", "changed")
	case whodis.FieldRegistrar:
		return nonEmpty(result.Object.Registrar)
	case whodis.FieldRegistry:
		return nonEmpty(result.Object.Registry)
	case whodis.FieldStatus:
		return result.Object.Status
	case whodis.FieldNameservers:
		return result.Object.Nameservers
	case whodis.FieldDNSSEC:
		return nonEmpty(result.Object.DNSSEC)
	case whodis.FieldProtocol:
		return nonEmpty(string(result.Route.Protocol))
	default:
		return nil
	}
}

func eventValues(events []whodis.Event, actions ...string) []string {
	var values []string
	for _, event := range events {
		for _, action := range actions {
			if strings.EqualFold(strings.TrimSpace(event.Action), action) && strings.TrimSpace(event.Date) != "" {
				values = append(values, strings.TrimSpace(event.Date))
				break
			}
		}
	}
	return values
}

func nonEmpty(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return []string{strings.TrimSpace(value)}
}

var (
	privacyEmailPattern  = regexp.MustCompile(`(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b`)
	privacySecretPattern = regexp.MustCompile(`(?i)\b(authorization|api[-_ ]?key|(?:[a-z0-9]+[-_])*token|secret|password|cookie|x-otx-api-key)\b(\s*[:=]\s*)([^\r\n]+)`)
	privacyBearerPattern = regexp.MustCompile(`(?i)\bbearer\s+[^\s;,]+`)
	privacyURLPattern    = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)
)

// The JSON round trip detaches nested slices and maps and drops non-serialized
// fields, including registration source bodies, before any renderer runs.
func privacyRedactedCopy[T any](input T) (T, error) {
	var clone T
	encoded, err := json.Marshal(input)
	if err != nil {
		return clone, err
	}
	if err := json.Unmarshal(encoded, &clone); err != nil {
		return clone, err
	}
	redactPrivacyValue(reflect.ValueOf(&clone).Elem(), "")
	return clone, nil
}

func redactPrivacyValue(value reflect.Value, context string) {
	if !value.IsValid() {
		return
	}
	switch value.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !value.IsNil() {
			redactPrivacyValue(value.Elem(), context)
		}
	case reflect.Struct:
		redactPrivacyStruct(value)
		valueType := value.Type()
		for index := 0; index < value.NumField(); index++ {
			if valueType.Field(index).PkgPath == "" {
				redactPrivacyValue(value.Field(index), valueType.Field(index).Name)
			}
		}
	case reflect.Slice, reflect.Array:
		redactPrivacySlice(value, context)
	case reflect.Map:
		redactPrivacyMap(value, context)
	case reflect.String:
		if value.CanSet() {
			value.SetString(redactPrivacyString(value.String(), context))
		}
	}
}

func redactPrivacyStruct(value reflect.Value) {
	if !value.CanAddr() || !value.Addr().CanInterface() {
		return
	}
	// WHOIS extras duplicate unstructured contact records under registry-specific keys.
	if object, ok := value.Addr().Interface().(*whodis.Object); ok {
		object.Extras = nil
	}
	if entity, ok := value.Addr().Interface().(*whodis.Entity); ok {
		for index := range entity.Address {
			if strings.TrimSpace(entity.Address[index]) != "" {
				entity.Address[index] = "[redacted]"
			}
		}
	}
	if evidence, ok := value.Addr().Interface().(*whodis.InvestigationEvidence); ok && sensitivePrivacyName(normalizePrivacyName(evidence.Field)) && evidence.Value != "" {
		evidence.Value = "[redacted]"
	}
}

func redactPrivacySlice(value reflect.Value, context string) {
	if value.Kind() == reflect.Slice && value.Type().Elem().Kind() == reflect.Uint8 && normalizePrivacyName(context) == "raw" {
		if value.CanSet() {
			value.SetZero()
		}
		return
	}
	for index := 0; index < value.Len(); index++ {
		redactPrivacyValue(value.Index(index), context)
	}
}

func redactPrivacyMap(value reflect.Value, context string) {
	if value.IsNil() {
		return
	}
	iterator := value.MapRange()
	for iterator.Next() {
		key := iterator.Key()
		childContext := context
		if key.Kind() == reflect.String {
			childContext = key.String()
		}
		element := reflect.New(value.Type().Elem()).Elem()
		element.Set(iterator.Value())
		redactPrivacyValue(element, childContext)
		value.SetMapIndex(key, element)
	}
}

func redactPrivacyString(value, context string) string {
	if strings.TrimSpace(value) == "" {
		return value
	}
	normalizedContext := normalizePrivacyName(context)
	if normalizedContext == "raw" {
		return ""
	}
	if sensitivePrivacyName(normalizedContext) {
		return "[redacted]"
	}
	if normalizedContext == "resolver" && value != "system" && value != "authoritative" {
		return "[redacted-endpoint]"
	}
	value = privacyURLPattern.ReplaceAllStringFunc(value, sanitizePrivacyURL)
	value = privacyEmailPattern.ReplaceAllString(value, "[redacted-email]")
	value = privacySecretPattern.ReplaceAllString(value, "${1}${2}[redacted]")
	value = privacyBearerPattern.ReplaceAllString(value, "Bearer [redacted]")
	if endpointPrivacyContext(normalizedContext) {
		return sanitizePrivacyEndpoint(value)
	}
	return value
}

func normalizePrivacyName(value string) string {
	value = strings.ToLower(value)
	var normalized strings.Builder
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
			normalized.WriteRune(character)
		}
	}
	return normalized.String()
}

func sensitivePrivacyName(normalized string) bool {
	for _, marker := range []string{"contact", "email", "phone", "postaladdress", "authorization", "apikey", "token", "secret", "password", "cookie"} {
		if strings.Contains(normalized, marker) {
			return true
		}
	}
	return false
}

func endpointPrivacyContext(normalized string) bool {
	switch normalized {
	case "endpoint", "authority", "resolver", "server", "url", "finalurl", "canonicalurl", "cloudsource", "originsource":
		return true
	default:
		return false
	}
}

func sanitizePrivacyEndpoint(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return value
	}
	if strings.Contains(trimmed, "://") {
		return sanitizePrivacyURL(trimmed)
	}
	host := trimmed
	if parsedHost, _, err := net.SplitHostPort(trimmed); err == nil {
		host = parsedHost
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if privateOrLocalPrivacyHost(host) {
		return "[redacted-endpoint]"
	}
	return value
}

func sanitizePrivacyURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return "[redacted-url]"
	}
	if parsed.Scheme == "sdns" || parsed.Scheme == "dnscrypt" || privateOrLocalPrivacyHost(parsed.Hostname()) {
		return "[redacted-url]"
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	parsed.RawFragment = ""
	return parsed.String()
}

func privateOrLocalPrivacyHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	if withoutZone, _, found := strings.Cut(host, "%"); found {
		host = withoutZone
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return privatePrivacyIP(address.Unmap())
	}
	if !strings.Contains(host, ".") {
		return true
	}
	for _, suffix := range []string{"localhost", "local", "lan", "home", "internal", "intranet", "corp", "home.arpa"} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func privatePrivacyIP(address netip.Addr) bool {
	if address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
		return true
	}
	return netip.MustParsePrefix("100.64.0.0/10").Contains(address)
}
