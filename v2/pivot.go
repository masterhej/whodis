package whodis

import (
	"encoding/json"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// PivotItem is one canonical follow-up target extracted from a report.
// Source identifies the evidence section that produced the value and
// FromTarget identifies the report subject it came from.
type PivotItem struct {
	Kind       string `json:"kind" yaml:"kind"`
	Value      string `json:"value" yaml:"value"`
	Source     string `json:"source" yaml:"source"`
	FromTarget string `json:"from_target" yaml:"from_target"`
}

var pivotAllKinds = []string{"ip", "ns", "mx", "asn", "handle", "san", "cname", "ptr", "related"}

// ExtractPivots extracts deduplicated, canonical pivot targets from reports.
// Supported kinds are ip, ns, mx, asn, handle, san, cname, ptr, and related;
// the kind all enables every supported kind. Extraction order is deterministic:
// report order is preserved and evidence is walked in registration, DNS,
// diagnosis, then investigation order.
func ExtractPivots(reports []Report, kinds []string) []PivotItem {
	wanted := pivotKindSelection(kinds)
	if len(wanted) == 0 {
		return nil
	}
	var items []PivotItem
	for index := range reports {
		report := &reports[index]
		target := report.Subject.Canonical
		items = append(items, registrationPivots(report, target, wanted)...)
		items = append(items, reportDNSPivots(report, target, wanted)...)
		items = append(items, diagnosisPivots(report, target, wanted)...)
		items = append(items, investigationPivots(report, target, wanted)...)
	}
	return deduplicatePivots(items)
}

func pivotKindSelection(kinds []string) map[string]bool {
	wanted := make(map[string]bool, len(pivotAllKinds))
	for _, value := range kinds {
		for _, part := range strings.Split(value, ",") {
			kind := strings.ToLower(strings.TrimSpace(part))
			if kind == "all" {
				for _, supported := range pivotAllKinds {
					wanted[supported] = true
				}
				continue
			}
			for _, supported := range pivotAllKinds {
				if kind == supported {
					wanted[kind] = true
				}
			}
		}
	}
	return wanted
}

func deduplicatePivots(items []PivotItem) []PivotItem {
	seen := make(map[string]bool, len(items))
	result := make([]PivotItem, 0, len(items))
	for _, item := range items {
		key := item.Kind + "\x00" + strings.ToLower(item.Value)
		if item.Value == "" || seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, item)
	}
	return result
}

func addPivot(items []PivotItem, wanted map[string]bool, kind, value, source, target string) []PivotItem {
	if !wanted[kind] {
		return items
	}
	value = canonicalPivotValue(kind, value)
	if value == "" {
		return items
	}
	return append(items, PivotItem{Kind: kind, Value: value, Source: source, FromTarget: target})
}

func canonicalPivotValue(kind, value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	switch kind {
	case "ip":
		return canonicalPivotAddress(value)
	case "asn":
		return canonicalPivotASN(value)
	case "handle":
		return strings.ToUpper(value)
	default:
		return canonicalPivotHostname(kind, value)
	}
}

func canonicalPivotAddress(value string) string {
	if address, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
		return address.Unmap().String()
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		if address, parseErr := netip.ParseAddr(strings.Trim(host, "[]")); parseErr == nil {
			return address.Unmap().String()
		}
	}
	return ""
}

func canonicalPivotASN(value string) string {
	value = strings.ToUpper(strings.TrimSpace(value))
	value = strings.TrimPrefix(value, "AS")
	if value == "" {
		return ""
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return "AS" + value
}

func canonicalPivotHostname(kind, value string) string {
	if kind == "mx" {
		fields := strings.Fields(value)
		if len(fields) > 1 {
			if _, err := strconv.Atoi(fields[0]); err == nil {
				value = fields[len(fields)-1]
			}
		}
	}
	if strings.ContainsAny(value, " \t\r\n") {
		return ""
	}
	return normalizeDNSName(value)
}

func registrationPivots(report *Report, target string, wanted map[string]bool) []PivotItem {
	if report.Registration == nil {
		return nil
	}
	object := report.Registration.Object
	var items []PivotItem
	for _, value := range object.Nameservers {
		items = addPivot(items, wanted, "ns", value, "registration.object.nameservers", target)
	}
	items = addPivot(items, wanted, "asn", object.ASN, "registration.object.asn", target)
	items = addPivot(items, wanted, "handle", object.Handle, "registration.object.handle", target)
	items = appendEntityPivots(items, object.Entities, wanted, target)
	return items
}

func appendEntityPivots(items []PivotItem, entities []Entity, wanted map[string]bool, target string) []PivotItem {
	for _, entity := range entities {
		items = addPivot(items, wanted, "handle", entity.Handle, "registration.object.entities", target)
		items = appendEntityPivots(items, entity.Entities, wanted, target)
	}
	return items
}

func reportDNSPivots(report *Report, target string, wanted map[string]bool) []PivotItem {
	items := dnsOperationPivots(report.DNS, target, wanted)
	if report.Diagnosis != nil {
		items = append(items, dnsOperationPivots(report.Diagnosis.DNS, target, wanted)...)
		items = append(items, dnsOperationPivots(report.Diagnosis.Delegation, target, wanted)...)
	}
	return items
}

func dnsOperationPivots(result *DNSOperationResult, target string, wanted map[string]bool) []PivotItem {
	if result == nil {
		return nil
	}
	var items []PivotItem
	if result.Inventory != nil {
		items = appendDNSRecordPivots(items, result.Inventory.Records, "dns.inventory", target, wanted)
	}
	if result.Transfer != nil {
		items = appendDNSRecordPivots(items, result.Transfer.Records, "dns.transfer", target, wanted)
	}
	for _, message := range result.Messages {
		items = appendDNSRecordPivots(items, message.Answer, "dns.message.answer", target, wanted)
		items = appendDNSRecordPivots(items, message.Authority, "dns.message.authority", target, wanted)
		items = appendDNSRecordPivots(items, message.Additional, "dns.message.additional", target, wanted)
	}
	for _, measurement := range result.Remote {
		items = appendDNSRecordPivots(items, measurement.Answers, "dns.remote", target, wanted)
	}
	return items
}

func appendDNSRecordPivots(items []PivotItem, records []DNSRecord, source, target string, wanted map[string]bool) []PivotItem {
	for _, record := range records {
		kind := ""
		switch strings.ToUpper(strings.TrimSpace(record.Type)) {
		case "A", "AAAA":
			kind = "ip"
		case "NS":
			kind = "ns"
		case "MX":
			kind = "mx"
		case "CNAME":
			kind = "cname"
		case "PTR":
			kind = "ptr"
		}
		if kind != "" {
			items = addPivot(items, wanted, kind, record.Value, source, target)
		}
	}
	return items
}

func diagnosisPivots(report *Report, target string, wanted map[string]bool) []PivotItem {
	diagnosis := report.Diagnosis
	if diagnosis == nil {
		return nil
	}
	var items []PivotItem
	for _, probe := range diagnosis.TLS {
		items = appendSANPivots(items, probe.DNSNames, "diagnosis.tls", target, wanted)
	}
	for _, probe := range diagnosis.Mail {
		if probe.TLS != nil {
			items = appendSANPivots(items, probe.TLS.DNSNames, "diagnosis.mail.tls", target, wanted)
		}
	}
	for _, probe := range diagnosis.Reachability {
		items = addPivot(items, wanted, "ip", probe.Address, "diagnosis.reachability.address", target)
	}
	for _, probe := range diagnosis.HTTP {
		items = addPivot(items, wanted, "ip", probe.Address, "diagnosis.http.address", target)
	}
	return items
}

func appendSANPivots(items []PivotItem, names []string, source, target string, wanted map[string]bool) []PivotItem {
	for _, name := range names {
		items = addPivot(items, wanted, "san", name, source, target)
	}
	return items
}

func investigationPivots(report *Report, target string, wanted map[string]bool) []PivotItem {
	investigation := report.Investigation
	if investigation == nil {
		return nil
	}
	var items []PivotItem
	for _, network := range investigation.Networks {
		items = addPivot(items, wanted, "ip", network.Address, "investigation.networks.address", target)
		items = addPivot(items, wanted, "asn", network.OriginASN, "investigation.networks.origin_asn", target)
		for _, ptr := range network.PTR {
			items = addPivot(items, wanted, "ptr", ptr, "investigation.networks.ptr", target)
		}
	}
	for _, related := range investigation.Related {
		items = addPivot(items, wanted, "related", related.Hostname, "investigation.related.hostname", target)
	}
	return items
}

// ProjectReportFields projects dot-separated JSON field paths from a report.
// Numeric segments index arrays and the wildcard segment * traverses every
// array element or object member. Missing paths are represented as nil.
func ProjectReportFields(report Report, paths []string) map[string]any {
	payload, err := json.Marshal(report)
	if err != nil {
		return nil
	}
	var document any
	if err := json.Unmarshal(payload, &document); err != nil {
		return nil
	}
	projected := make(map[string]any, len(paths))
	for _, path := range paths {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		values, wildcard := projectPathValues(document, strings.Split(path, "."), false)
		projected[path] = collapseProjectedValues(values, wildcard)
	}
	return projected
}

func projectPathValues(value any, segments []string, wildcard bool) ([]any, bool) {
	if len(segments) == 0 {
		return []any{value}, wildcard
	}
	segment := segments[0]
	if segment == "*" {
		return projectWildcardValues(value, segments[1:])
	}
	switch node := value.(type) {
	case map[string]any:
		child, exists := node[segment]
		if !exists {
			return nil, wildcard
		}
		return projectPathValues(child, segments[1:], wildcard)
	case []any:
		index, err := strconv.Atoi(segment)
		if err != nil || index < 0 || index >= len(node) {
			return nil, wildcard
		}
		return projectPathValues(node[index], segments[1:], wildcard)
	default:
		return nil, wildcard
	}
}

func projectWildcardValues(value any, segments []string) ([]any, bool) {
	var values []any
	switch node := value.(type) {
	case []any:
		for _, child := range node {
			childValues, _ := projectPathValues(child, segments, true)
			values = append(values, childValues...)
		}
	case map[string]any:
		keys := make([]string, 0, len(node))
		for key := range node {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			childValues, _ := projectPathValues(node[key], segments, true)
			values = append(values, childValues...)
		}
	}
	return values, true
}

func collapseProjectedValues(values []any, wildcard bool) any {
	if wildcard {
		return values
	}
	if len(values) == 0 {
		return nil
	}
	return values[0]
}
