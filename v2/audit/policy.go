package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Alex9001/whodis/v2"
	"gopkg.in/yaml.v3"
)

type EvaluateOptions struct {
	Scrutiny Scrutiny
	Policy   *Policy
}

// LoadPolicy loads a strict YAML or JSON policy. Unknown fields are rejected.
func LoadPolicy(path string) (Policy, error) {
	payload, err := readRegularFile(path, 2<<20, true)
	if err != nil {
		return Policy{}, err
	}
	return decodePolicy(payload)
}

func decodePolicy(payload []byte) (Policy, error) {
	var raw struct {
		SchemaVersion int    `yaml:"policy_schema_version"`
		Name          string `yaml:"name"`
		Rules         []struct {
			ID       string          `yaml:"id"`
			Type     string          `yaml:"type"`
			Severity whodis.Severity `yaml:"severity"`
			Config   map[string]any  `yaml:"config"`
		} `yaml:"rules"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(payload))
	decoder.KnownFields(true)
	if err := decoder.Decode(&raw); err != nil {
		return Policy{}, err
	}
	if err := decoder.Decode(new(yaml.Node)); err != io.EOF {
		return Policy{}, fmt.Errorf("expected exactly one policy document")
	}
	policy := Policy{SchemaVersion: raw.SchemaVersion, Name: raw.Name}
	for _, rule := range raw.Rules {
		config, err := json.Marshal(rule.Config)
		if err != nil {
			return Policy{}, err
		}
		policy.Rules = append(policy.Rules, Rule{ID: rule.ID, Type: rule.Type, Severity: rule.Severity, Config: config})
	}
	if err := ValidatePolicy(policy); err != nil {
		return Policy{}, err
	}
	return policy, nil
}

func ValidatePolicy(policy Policy) error {
	if policy.SchemaVersion != PolicySchemaVersion {
		return fmt.Errorf("unsupported policy schema %d", policy.SchemaVersion)
	}
	seen := map[string]bool{}
	known := map[string]bool{"minimum_registration_days": true, "required_status": true, "forbidden_status": true, "required_dns_record": true, "expected_nameserver": true, "expected_mx": true, "required_dnssec": true, "required_dnssec_validation": true, "minimum_tls_days": true, "maximum_finding_severity": true, "allow_diff_path": true}
	for _, rule := range policy.Rules {
		if strings.TrimSpace(rule.ID) == "" || seen[rule.ID] {
			return fmt.Errorf("policy rule IDs must be non-empty and unique")
		}
		seen[rule.ID] = true
		if !known[rule.Type] {
			return fmt.Errorf("unknown policy rule type %q", rule.Type)
		}
		if rule.Severity != whodis.SeverityInfo && rule.Severity != whodis.SeverityWarning && rule.Severity != whodis.SeverityError {
			return fmt.Errorf("rule %s has invalid severity", rule.ID)
		}
		if err := validateRuleConfig(rule); err != nil {
			return fmt.Errorf("rule %s: %w", rule.ID, err)
		}
	}
	return nil
}

func validateRuleConfig(rule Rule) error {
	var config map[string]any
	if len(rule.Config) > 0 {
		if err := json.Unmarshal(rule.Config, &config); err != nil {
			return fmt.Errorf("config must be an object: %w", err)
		}
	}
	allowed := map[string]bool{}
	requiredString := ""
	requiredNumber := ""
	switch rule.Type {
	case "minimum_registration_days", "minimum_tls_days":
		allowed["days"], requiredNumber = true, "days"
	case "required_status", "forbidden_status", "expected_nameserver", "expected_mx":
		allowed["value"], requiredString = true, "value"
	case "required_dns_record":
		allowed["type"], allowed["value"], requiredString = true, true, "type"
		if value, exists := config["value"]; exists {
			if _, ok := value.(string); !ok {
				return fmt.Errorf("config.value must be a string")
			}
		}
	case "required_dnssec", "required_dnssec_validation":
		allowed["state"], requiredString = true, "state"
	case "maximum_finding_severity":
		allowed["severity"], requiredString = true, "severity"
	case "allow_diff_path":
		allowed["path"], requiredString = true, "path"
	}
	for key := range config {
		if !allowed[key] {
			return fmt.Errorf("unknown config field %q", key)
		}
	}
	if requiredString != "" {
		value, ok := config[requiredString].(string)
		if !ok || strings.TrimSpace(value) == "" {
			return fmt.Errorf("config.%s must be a non-empty string", requiredString)
		}
	}
	if requiredNumber != "" {
		value, ok := config[requiredNumber].(float64)
		if !ok || value < 0 || value != float64(int(value)) {
			return fmt.Errorf("config.%s must be a non-negative whole number", requiredNumber)
		}
	}
	return validateRuleValues(rule.Type, config)
}

func validateRuleValues(ruleType string, config map[string]any) error {
	switch ruleType {
	case "maximum_finding_severity":
		value := whodis.Severity(strings.ToLower(stringConfig(config, "severity")))
		if value != whodis.SeverityInfo && value != whodis.SeverityWarning && value != whodis.SeverityError {
			return fmt.Errorf("config.severity must be info, warning, or error")
		}
	case "required_dnssec_validation":
		switch strings.ToLower(stringConfig(config, "state")) {
		case "secure", "insecure", "bogus", "indeterminate":
		default:
			return fmt.Errorf("config.state must be secure, insecure, bogus, or indeterminate")
		}
	}
	return nil
}

// Evaluate applies a scrutiny preset and optional custom policy.
func Evaluate(batch whodis.BatchReport, changes *ChangeSet, options EvaluateOptions) (CheckReport, error) {
	if options.Scrutiny == "" {
		options.Scrutiny = ScrutinyStandard
	}
	if options.Scrutiny != ScrutinyBasic && options.Scrutiny != ScrutinyStandard && options.Scrutiny != ScrutinyStrict {
		return CheckReport{}, fmt.Errorf("scrutiny must be basic, standard, or strict")
	}
	if options.Policy != nil {
		if err := ValidatePolicy(*options.Policy); err != nil {
			return CheckReport{}, err
		}
	}
	report := CheckReport{SchemaVersion: CheckSchemaVersion, Scrutiny: options.Scrutiny, EvaluatedAt: time.Now().UTC(), Changes: changes}
	for index, item := range batch.Reports {
		report.Subjects = append(report.Subjects, item.Subject)
		report.Errors = append(report.Errors, item.Errors...)
		report.Results = append(report.Results, attributeRuleResults(evaluateBuiltins(item, options.Scrutiny), index, item.Subject)...)
		if options.Policy != nil {
			report.Results = append(report.Results, attributeRuleResults(evaluateCustom(item, *options.Policy), index, item.Subject)...)
		}
	}
	if changes != nil {
		allowed := allowedDiffPaths(options.Policy)
		for index, change := range changes.Changes {
			if pathAllowed(change.Path, allowed) {
				continue
			}
			report.Results = append(report.Results, RuleResult{RuleID: fmt.Sprintf("change.%d", index+1), Status: CheckFail, Severity: whodis.SeverityWarning, Message: changeSummary(change), Evidence: map[string]string{"path": change.Path}})
		}
		if len(changes.Warnings) > 0 {
			report.Results = append(report.Results, RuleResult{RuleID: "change.completeness", Status: CheckUnknown, Severity: whodis.SeverityWarning, Message: strings.Join(changes.Warnings, "; ")})
		}
	}
	for _, result := range report.Results {
		switch result.Status {
		case CheckPass:
			report.Summary.Passed++
		case CheckFail:
			report.Summary.Failed++
		case CheckUnknown:
			report.Summary.Unknown++
		case CheckSkipped:
			report.Summary.Skipped++
		}
		if result.Severity == whodis.SeverityWarning {
			report.Summary.Warnings++
		}
	}
	return report, nil
}

func attributeRuleResults(results []RuleResult, reportIndex int, subject whodis.Subject) []RuleResult {
	for index := range results {
		itemIndex := reportIndex
		itemSubject := subject
		results[index].ReportIndex = &itemIndex
		results[index].Subject = &itemSubject
	}
	return results
}

func evaluateBuiltins(report whodis.Report, scrutiny Scrutiny) []RuleResult {
	prefix := report.Subject.Canonical + ": "
	var results []RuleResult
	if report.Registration == nil {
		results = append(results, RuleResult{RuleID: "registration.available", Status: CheckUnknown, Severity: whodis.SeverityError, Message: prefix + "registration data is unavailable"})
	} else {
		expiration, conflicts := resolveExpiration(report.Registration.Object.Events)
		switch {
		case expiration.IsZero():
			results = append(results, RuleResult{RuleID: "registration.expiration", Status: CheckUnknown, Severity: whodis.SeverityWarning, Message: prefix + "registration expiration was not published"})
		case expiration.Before(time.Now()):
			results = append(results, RuleResult{RuleID: "registration.expiration", Status: CheckFail, Severity: whodis.SeverityError, Message: prefix + "registration is expired", Evidence: expirationEvidence(expiration, conflicts)})
		default:
			days := int(time.Until(expiration).Hours() / 24)
			severity := whodis.SeverityInfo
			status := CheckPass
			if days < 30 && scrutiny != ScrutinyBasic {
				severity = whodis.SeverityWarning
				if scrutiny == ScrutinyStrict {
					status = CheckFail
				}
			}
			results = append(results, RuleResult{RuleID: "registration.expiration", Status: status, Severity: severity, Message: fmt.Sprintf("%sregistration expires in %d days", prefix, days), Evidence: expirationEvidence(expiration, conflicts)})
		}
	}
	dns := reportDNS(report)
	if dns == nil || dns.Inventory == nil {
		results = append(results, RuleResult{RuleID: "dns.available", Status: CheckUnknown, Severity: whodis.SeverityError, Message: prefix + "DNS inventory is unavailable"})
	} else {
		nameservers := 0
		for _, record := range dns.Inventory.Records {
			if record.Type == "NS" {
				nameservers++
			}
		}
		if nameservers == 0 {
			results = append(results, RuleResult{RuleID: "dns.nameservers", Status: CheckFail, Severity: whodis.SeverityError, Message: prefix + "no authoritative nameserver records were discovered"})
		} else {
			results = append(results, RuleResult{RuleID: "dns.nameservers", Status: CheckPass, Severity: whodis.SeverityInfo, Message: fmt.Sprintf("%s%d authoritative nameserver records discovered", prefix, nameservers)})
		}
		switch dnssecValidationState(dns.Messages) {
		case "bogus":
			results = append(results, RuleResult{RuleID: "dns.dnssec", Status: CheckFail, Severity: whodis.SeverityError, Message: prefix + "DNSSEC validation is bogus"})
		case "secure":
			results = append(results, RuleResult{RuleID: "dns.dnssec", Status: CheckPass, Severity: whodis.SeverityInfo, Message: prefix + "DNSSEC validation succeeded"})
		default:
			if scrutiny != ScrutinyBasic {
				status := CheckPass
				severity := whodis.SeverityWarning
				if scrutiny == ScrutinyStrict {
					status = CheckFail
				}
				results = append(results, RuleResult{RuleID: "dns.dnssec", Status: status, Severity: severity, Message: prefix + "no secure DNSSEC validation was observed"})
			}
		}
	}
	for _, finding := range reportFindings(report) {
		status := CheckPass
		if finding.Severity == whodis.SeverityError || (scrutiny == ScrutinyStrict && finding.Severity == whodis.SeverityWarning) {
			status = CheckFail
		}
		results = append(results, RuleResult{RuleID: "diagnose." + finding.ID, Status: status, Severity: finding.Severity, Message: prefix + finding.Summary, Evidence: finding.Evidence})
	}
	if report.Diagnosis != nil {
		for _, tlsProbe := range report.Diagnosis.TLS {
			if !tlsProbe.NotAfter.IsZero() && tlsProbe.NotAfter.Before(time.Now()) {
				results = append(results, RuleResult{RuleID: "tls.expiration." + tlsProbe.ServerName, Status: CheckFail, Severity: whodis.SeverityError, Message: prefix + "TLS certificate is expired"})
			}
		}
	}
	return results
}

func evaluateCustom(report whodis.Report, policy Policy) []RuleResult {
	results := make([]RuleResult, 0, len(policy.Rules))
	for _, rule := range policy.Rules {
		if rule.Type != "allow_diff_path" {
			results = append(results, evaluateCustomRule(report, rule))
		}
	}
	return results
}

func evaluateCustomRule(report whodis.Report, rule Rule) RuleResult {
	result := unevaluatedRuleResult(rule)
	var config map[string]any
	_ = json.Unmarshal(rule.Config, &config)
	switch rule.Type {
	case "minimum_registration_days":
		return evaluateMinimumRegistrationDays(report, config, result)
	case "required_status", "forbidden_status":
		return evaluateRegistrationStatus(report, rule.Type, config, result)
	case "required_dnssec":
		return evaluateRequiredDNSSEC(report, config, result)
	case "required_dnssec_validation":
		return evaluateRequiredDNSSECValidation(report, config, result)
	case "expected_nameserver", "expected_mx", "required_dns_record":
		return evaluateRequiredDNSRecord(report, rule.Type, config, result)
	case "minimum_tls_days":
		return evaluateMinimumTLSDays(report, config, result)
	case "maximum_finding_severity":
		return evaluateMaximumFindingSeverity(report, config, result)
	default:
		return result
	}
}

func unevaluatedRuleResult(rule Rule) RuleResult {
	return RuleResult{
		RuleID: rule.ID, Status: CheckUnknown, Severity: rule.Severity,
		Message: "rule could not be evaluated",
	}
}

func evaluateMinimumRegistrationDays(report whodis.Report, config map[string]any, result RuleResult) RuleResult {
	if report.Registration == nil {
		return result
	}
	expires, conflicts := resolveExpiration(report.Registration.Object.Events)
	if expires.IsZero() {
		return result
	}
	days := int(time.Until(expires).Hours() / 24)
	result.Status = CheckPass
	result.Message = fmt.Sprintf("registration lifetime is %d days", days)
	result.Evidence = expirationEvidence(expires, conflicts)
	if days < int(numberConfig(config, "days")) {
		result.Status = CheckFail
	}
	return result
}

func evaluateRegistrationStatus(report whodis.Report, ruleType string, config map[string]any, result RuleResult) RuleResult {
	if report.Registration == nil {
		return result
	}
	wanted := stringConfig(config, "value")
	present := containsFold(report.Registration.Object.Status, wanted)
	result.Status = CheckPass
	if (ruleType == "required_status" && !present) || (ruleType == "forbidden_status" && present) {
		result.Status = CheckFail
	}
	result.Message = fmt.Sprintf("registration status %q present=%t", wanted, present)
	return result
}

func evaluateRequiredDNSSEC(report whodis.Report, config map[string]any, result RuleResult) RuleResult {
	expected := strings.ToLower(stringConfig(config, "state"))
	if expected == "secure" {
		return evaluateRequiredDNSSECValidation(report, config, result)
	}
	actual := ""
	if report.Registration != nil {
		actual = strings.ToLower(strings.TrimSpace(report.Registration.Object.DNSSEC))
	}
	if actual == "" {
		return result
	}
	result.Status = CheckPass
	if actual != expected {
		result.Status = CheckFail
	}
	result.Message = fmt.Sprintf("DNSSEC state is %s; expected %s", actual, expected)
	return result
}

func evaluateRequiredDNSSECValidation(report whodis.Report, config map[string]any, result RuleResult) RuleResult {
	dns := reportDNS(report)
	if dns == nil || len(dns.Messages) == 0 {
		return result
	}
	actual := dnssecValidationState(dns.Messages)
	if actual == "" {
		return result
	}
	expected := strings.ToLower(stringConfig(config, "state"))
	result.Status = CheckPass
	if actual != expected {
		result.Status = CheckFail
	}
	result.Message = fmt.Sprintf("DNSSEC validation state is %s; expected %s", actual, expected)
	result.Evidence = map[string]string{"state": actual, "expected": expected}
	return result
}

func dnssecValidationState(messages []whodis.DNSMessage) string {
	var bogus, secure, insecure, indeterminate bool
	for _, message := range messages {
		switch strings.ToLower(strings.TrimSpace(message.DNSSEC)) {
		case "bogus":
			bogus = true
		case "secure":
			secure = true
		case "insecure":
			insecure = true
		case "indeterminate":
			indeterminate = true
		}
	}
	switch {
	case bogus:
		return "bogus"
	case secure:
		return "secure"
	case insecure:
		return "insecure"
	case indeterminate:
		return "indeterminate"
	default:
		return ""
	}
}

func evaluateRequiredDNSRecord(report whodis.Report, ruleType string, config map[string]any, result RuleResult) RuleResult {
	dns := reportDNS(report)
	wantedType := requiredDNSRecordType(ruleType, config)
	owner := report.Subject.Canonical
	if report.Operation == whodis.OperationInspect && report.Subject.RegistrationDomain != "" {
		owner = report.Subject.RegistrationDomain
	}
	wantedValue := stringConfig(config, "value")
	for _, record := range dnsCandidateRecords(dns) {
		if dnsNameEqual(record.Name, owner) && strings.EqualFold(record.Type, wantedType) && matchesRecordValue(wantedType, record.Value, wantedValue, ruleType == "expected_mx") {
			result.Status = CheckPass
			result.Message = fmt.Sprintf("required %s record found=true", wantedType)
			return result
		}
	}
	if incomplete, reason := dnsInventoryIncomplete(report, dns, owner, wantedType); incomplete {
		return incompleteDNSRecordResult(result, wantedType, reason)
	}
	hasInventoryRecords := dns != nil && dns.Inventory != nil && len(dns.Inventory.Records) > 0
	if !hasInventoryRecords && !hasUsableDNSMessage(dns, owner, wantedType) {
		return result
	}
	result.Status = CheckFail
	result.Message = fmt.Sprintf("required %s record found=false", wantedType)
	return result
}

func dnsCandidateRecords(dns *whodis.DNSOperationResult) []whodis.DNSRecord {
	if dns == nil {
		return nil
	}
	var records []whodis.DNSRecord
	if dns.Inventory != nil {
		records = append(records, dns.Inventory.Records...)
	}
	for _, message := range dns.Messages {
		if isUsableDNSMessage(message) {
			records = append(records, message.Answer...)
		}
	}
	return records
}

func incompleteDNSRecordResult(result RuleResult, wantedType, reason string) RuleResult {
	result.Status = CheckUnknown
	result.Message = fmt.Sprintf("required %s record could not be confirmed due to incomplete DNS inventory", wantedType)
	if reason = strings.TrimSpace(reason); reason != "" {
		result.Evidence = map[string]string{"reason": reason}
	}
	return result
}

func requiredDNSRecordType(ruleType string, config map[string]any) string {
	switch ruleType {
	case "expected_nameserver":
		return "NS"
	case "expected_mx":
		return "MX"
	default:
		return strings.ToUpper(stringConfig(config, "type"))
	}
}

func dnsInventoryIncomplete(report whodis.Report, dns *whodis.DNSOperationResult, owner, wantedType string) (bool, string) {
	if hasUsableDNSMessage(dns, owner, wantedType) {
		return false, ""
	}
	for _, opErr := range report.Errors {
		if isDNSAffectingError(opErr) {
			return true, opErr.Message
		}
	}
	if dns != nil {
		if incomplete, reason := dnsMessagesIncomplete(dns.Messages, owner, wantedType); incomplete {
			return true, reason
		}
		if incomplete, reason := dnsWarningsIncomplete(dns.Warnings, true); incomplete {
			return true, reason
		}
		if dns.Inventory != nil {
			if incomplete, reason := dnsWarningsIncomplete(dns.Inventory.Warnings, true); incomplete {
				return true, reason
			}
		}
	}
	if report.Diagnosis != nil {
		if incomplete, reason := dnsWarningsIncomplete(report.Diagnosis.Warnings, false); incomplete {
			return true, reason
		}
	}
	return false, ""
}

func isDNSAffectingError(opErr whodis.OperationError) bool {
	provider := strings.ToLower(strings.TrimSpace(opErr.Provider))
	switch provider {
	case "dns", "inspect":
		return true
	case "diagnose":
		return !isNonDNSMessage(strings.ToLower(strings.TrimSpace(opErr.Message)))
	}
	switch opErr.Operation {
	case whodis.OperationDNSInventory, whodis.OperationDNSQuery, whodis.OperationDNSCompare, whodis.OperationDNSTrace:
		return true
	case whodis.OperationInspect:
		return provider == ""
	case whodis.OperationDiagnose:
		return provider == "" && !isNonDNSMessage(strings.ToLower(strings.TrimSpace(opErr.Message)))
	default:
		return false
	}
}

type dnsQuestionKey struct {
	name       string
	recordType string
}

func normalizeDNSQuestionKey(name, recordType string) dnsQuestionKey {
	return dnsQuestionKey{
		name:       strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), ".")),
		recordType: strings.ToUpper(strings.TrimSpace(recordType)),
	}
}

func isUsableDNSMessage(message whodis.DNSMessage) bool {
	if strings.TrimSpace(message.Error) != "" {
		return false
	}
	rcode := strings.ToUpper(strings.TrimSpace(message.Rcode))
	return rcode == "NOERROR" || rcode == "NXDOMAIN"
}

func dnsMessageFailureReason(message whodis.DNSMessage) string {
	if errText := strings.TrimSpace(message.Error); errText != "" {
		return errText
	}
	rcode := strings.ToUpper(strings.TrimSpace(message.Rcode))
	if rcode != "" && rcode != "NOERROR" && rcode != "NXDOMAIN" {
		return "DNS query returned " + strings.TrimSpace(message.Rcode)
	}
	return ""
}

func hasUsableDNSMessage(dns *whodis.DNSOperationResult, owner, wantedType string) bool {
	if dns == nil {
		return false
	}
	target := normalizeDNSQuestionKey(owner, wantedType)
	if target.name == "" || target.recordType == "" {
		return false
	}
	for _, message := range dns.Messages {
		if isUsableDNSMessage(message) && normalizeDNSQuestionKey(message.Name, message.Type) == target {
			return true
		}
	}
	return false
}

func dnsMessagesIncomplete(messages []whodis.DNSMessage, owner, wantedType string) (bool, string) {
	if len(messages) == 0 {
		return false, ""
	}
	usable := make(map[dnsQuestionKey]bool, len(messages))
	for _, message := range messages {
		if !isUsableDNSMessage(message) {
			continue
		}
		key := normalizeDNSQuestionKey(message.Name, message.Type)
		if key.name != "" && key.recordType != "" {
			usable[key] = true
		}
	}
	target := normalizeDNSQuestionKey(owner, wantedType)
	if target.name != "" && target.recordType != "" && usable[target] {
		return false, ""
	}
	firstUnrecovered := ""
	for _, message := range messages {
		reason := dnsMessageFailureReason(message)
		if reason == "" {
			continue
		}
		key := normalizeDNSQuestionKey(message.Name, message.Type)
		if key.name != "" && key.recordType != "" && usable[key] {
			continue
		}
		if target.name != "" && target.recordType != "" && key == target {
			return true, reason
		}
		if firstUnrecovered == "" {
			firstUnrecovered = reason
		}
	}
	if firstUnrecovered != "" {
		return true, firstUnrecovered
	}
	return false, ""
}

func dnsWarningsIncomplete(warnings []string, fromDNS bool) (bool, string) {
	for _, warning := range warnings {
		if isDNSIncompleteWarning(warning, fromDNS) {
			return true, warning
		}
	}
	return false, ""
}

func isDNSIncompleteWarning(warning string, fromDNS bool) bool {
	lower := strings.ToLower(strings.TrimSpace(warning))
	if lower == "" {
		return false
	}
	if containsAnySubstring(lower, "dnssec validation", "dnssec verification", "no dnssec", "no dnskey") {
		return false
	}
	if !fromDNS && isNonDNSMessage(lower) {
		return false
	}
	if !fromDNS && containsAnySubstring(lower, "context deadline exceeded", "context canceled", "context cancelled") {
		return true
	}
	if !fromDNS && !hasDNSWarningContext(lower) {
		return false
	}
	if hasConcreteDNSFailurePhrase(lower) {
		return true
	}
	return containsAnySubstring(lower, "dns query", "dns queries", "dns lookup", "dns inventory", "inventory query", "inventory queries", "inventory", "resolver", "nameserver", "delegation", "dnssec query", "dnssec lookup", "dns server") &&
		containsAnySubstring(lower, " failed", "fail:", "unavailable", "incomplete")
}

func isNonDNSMessage(lower string) bool {
	if lower == "" || hasDNSWarningContext(lower) {
		return false
	}
	return hasAnyToken(lower, "http", "https", "tls", "smtp", "mail", "path", "mta-sts", "traceroute") ||
		containsAnySubstring(lower, "service probe", "diagnostic destination", "diagnostic address")
}

func hasDNSWarningContext(lower string) bool {
	return hasAnyToken(lower,
		"dns",
		"dns-over-https",
		"dns-over-tls",
		"dnssec",
		"resolver",
		"resolvers",
		"nameserver",
		"nameservers",
		"delegation",
		"delegations",
		"inventory",
	)
}

func hasAnyToken(lower string, tokens ...string) bool {
	fields := strings.FieldsFunc(lower, func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' && r != '.'
	})
	for _, field := range fields {
		field = strings.Trim(field, ".")
		for _, token := range tokens {
			if field == token {
				return true
			}
		}
	}
	return false
}

func hasConcreteDNSFailurePhrase(lower string) bool {
	return containsAnySubstring(lower,
		"context deadline exceeded",
		"deadline exceeded",
		"context canceled",
		"context cancelled",
		"canceled",
		"cancelled",
		"i/o timeout",
		"timed out",
		"timeout",
		"servfail",
		"refused",
		"unreachable",
		"dns unavailable",
		"query failed",
		"queries failed",
		"lookup failed",
		"inventory failed",
		"resolver failed",
		"dns failed",
		"failed to query",
		"failed to resolve",
		"failed to collect",
		"dns error",
		"query error",
		"lookup error",
		"inventory error",
		"resolver error",
		"transport error",
		"network error",
		"i/o error",
		"error querying",
		"error resolving",
		"could not query",
		"could not resolve",
		"could not reach",
		"could not determine a system dns resolver",
		"no dns resolver",
		"no dns server",
		"no dns response",
		"no dns answer",
	)
}

func containsAnySubstring(value string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(value, needle) {
			return true
		}
	}
	return false
}

func dnsNameEqual(left, right string) bool {
	return strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(left), "."), strings.TrimSuffix(strings.TrimSpace(right), "."))
}

func matchesRecordValue(recordType, actual, wanted string, allowMXHost bool) bool {
	if wanted == "" {
		return true
	}
	switch recordType {
	case "MX":
		actualFields, expected := strings.Fields(actual), strings.Fields(wanted)
		if len(actualFields) != 2 || len(expected) == 0 {
			return false
		}
		preference, err := strconv.ParseUint(actualFields[0], 10, 16)
		if err != nil || !dnsNameEqual(actualFields[1], expected[len(expected)-1]) {
			return false
		}
		if len(expected) == 1 {
			return allowMXHost
		}
		expectedPreference, err := strconv.ParseUint(expected[0], 10, 16)
		return len(expected) == 2 && err == nil && preference == expectedPreference
	case "NS", "CNAME", "PTR", "DNAME":
		return dnsNameEqual(actual, wanted)
	case "A", "AAAA":
		left, leftErr := netip.ParseAddr(strings.TrimSpace(actual))
		right, rightErr := netip.ParseAddr(wanted)
		return leftErr == nil && rightErr == nil && left == right
	default:
		return strings.TrimSpace(actual) == wanted
	}
}

func evaluateMinimumTLSDays(report whodis.Report, config map[string]any, result RuleResult) RuleResult {
	if report.Diagnosis == nil || len(report.Diagnosis.TLS) == 0 {
		return result
	}
	minimum := int(numberConfig(config, "days"))
	unknownIndex := -1
	for index, probe := range report.Diagnosis.TLS {
		if probe.NotAfter.IsZero() {
			if unknownIndex < 0 {
				unknownIndex = index
			}
			continue
		}
		if int(time.Until(probe.NotAfter).Hours()/24) < minimum {
			result.Status = CheckFail
			result.Message = "a TLS certificate is below the minimum remaining lifetime"
			result.Evidence = map[string]string{"server_name": probe.ServerName, "not_after": probe.NotAfter.UTC().Format(time.RFC3339)}
			return result
		}
	}
	if unknownIndex >= 0 {
		probe := report.Diagnosis.TLS[unknownIndex]
		result.Status = CheckUnknown
		result.Message = "TLS certificate lifetime could not be determined for all probes"
		if probe.ServerName != "" || probe.Error != "" {
			result.Evidence = map[string]string{}
			if probe.ServerName != "" {
				result.Evidence["server_name"] = probe.ServerName
			}
			if probe.Error != "" {
				result.Evidence["error"] = probe.Error
			}
		}
		return result
	}
	result.Status = CheckPass
	result.Message = "TLS certificates satisfy minimum lifetime"
	return result
}

func evaluateMaximumFindingSeverity(report whodis.Report, config map[string]any, result RuleResult) RuleResult {
	if report.Diagnosis == nil && len(report.Findings) == 0 {
		return result
	}
	maximum := severityRank(whodis.Severity(strings.ToLower(stringConfig(config, "severity"))))
	result.Status = CheckPass
	result.Message = "diagnostic findings are within the severity limit"
	for _, finding := range reportFindings(report) {
		if severityRank(finding.Severity) > maximum {
			result.Status = CheckFail
			result.Message = "a diagnostic finding exceeds the severity limit"
			break
		}
	}
	return result
}

func reportFindings(report whodis.Report) []whodis.Finding {
	findings := append([]whodis.Finding(nil), report.Findings...)
	if report.Diagnosis != nil {
		findings = append(findings, report.Diagnosis.Findings...)
	}
	seen := make(map[string]bool, len(findings))
	unique := make([]whodis.Finding, 0, len(findings))
	for _, finding := range findings {
		key := finding.ID + "\x00" + string(finding.Severity) + "\x00" + finding.Title + "\x00" + finding.Summary
		if !seen[key] {
			seen[key] = true
			unique = append(unique, finding)
		}
	}
	return unique
}

var expirationDateLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05Z",
	"2006-01-02 15:04:05 UTC",
	"2006-01-02 15:04:05",
	"2006-01-02",
	"02-Jan-2006",
	"2-Jan-2006",
	"02-January-2006",
	"2006.01.02",
	"2006/01/02",
}

func parseExpirationDate(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, false
	}
	normalized := normalizeExpirationMonth(value)
	for _, layout := range expirationDateLayouts {
		if parsed, err := time.Parse(layout, normalized); err == nil {
			return parsed.UTC(), true
		}
	}
	return time.Time{}, false
}

func normalizeExpirationMonth(value string) string {
	parts := strings.Split(value, "-")
	if len(parts) != 3 || len(parts[1]) < 3 {
		return value
	}
	for _, r := range parts[1] {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return value
		}
	}
	parts[1] = strings.ToUpper(parts[1][:1]) + strings.ToLower(parts[1][1:])
	return strings.Join(parts, "-")
}

func expirationTime(events []whodis.Event) time.Time {
	earliest, _ := resolveExpiration(events)
	return earliest
}

func resolveExpiration(events []whodis.Event) (time.Time, []string) {
	var parsed []time.Time
	for _, event := range events {
		action := strings.ToLower(event.Action)
		if !strings.Contains(action, "expir") && !strings.Contains(action, "expiry") {
			continue
		}
		if value, ok := parseExpirationDate(event.Date); ok {
			parsed = append(parsed, value)
		}
	}
	if len(parsed) == 0 {
		return time.Time{}, nil
	}
	sort.Slice(parsed, func(left, right int) bool { return parsed[left].Before(parsed[right]) })
	earliest := parsed[0]
	distinct := []time.Time{earliest}
	for _, value := range parsed[1:] {
		if !value.Equal(distinct[len(distinct)-1]) {
			distinct = append(distinct, value)
		}
	}
	if len(distinct) <= 1 {
		return earliest, nil
	}
	conflicts := make([]string, len(distinct))
	for index, value := range distinct {
		conflicts[index] = value.UTC().Format(time.RFC3339Nano)
	}
	return earliest, conflicts
}

func expirationEvidence(expiration time.Time, conflicts []string) map[string]string {
	evidence := map[string]string{"expiration": expiration.UTC().Format(time.RFC3339Nano)}
	if len(conflicts) > 1 {
		evidence["conflicting_expirations"] = strings.Join(conflicts, ", ")
	}
	return evidence
}

func reportDNS(report whodis.Report) *whodis.DNSOperationResult {
	if report.DNS != nil {
		return report.DNS
	}
	if report.Diagnosis != nil {
		return report.Diagnosis.DNS
	}
	return nil
}

func stringConfig(config map[string]any, key string) string {
	value, _ := config[key].(string)
	return strings.TrimSpace(value)
}

func numberConfig(config map[string]any, key string) float64 {
	value, _ := config[key].(float64)
	return value
}

func containsFold(values []string, wanted string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), strings.TrimSpace(wanted)) {
			return true
		}
	}
	return false
}

func severityRank(severity whodis.Severity) int {
	switch severity {
	case whodis.SeverityError:
		return 3
	case whodis.SeverityWarning:
		return 2
	case whodis.SeverityInfo:
		return 1
	default:
		return 0
	}
}

func allowedDiffPaths(policy *Policy) []string {
	if policy == nil {
		return nil
	}
	var paths []string
	for _, rule := range policy.Rules {
		if rule.Type != "allow_diff_path" {
			continue
		}
		var config map[string]any
		_ = json.Unmarshal(rule.Config, &config)
		if path := stringConfig(config, "path"); path != "" {
			paths = append(paths, path)
		}
	}
	return paths
}

func pathAllowed(path string, patterns []string) bool {
	for _, pattern := range patterns {
		if path == pattern || (strings.HasSuffix(pattern, "*") && strings.HasPrefix(path, strings.TrimSuffix(pattern, "*"))) {
			return true
		}
	}
	return false
}

func SortedResults(results []RuleResult) []RuleResult {
	copyOfResults := append([]RuleResult(nil), results...)
	sort.Slice(copyOfResults, func(left, right int) bool { return copyOfResults[left].RuleID < copyOfResults[right].RuleID })
	return copyOfResults
}
