package whodis

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mattn/go-runewidth"
	"gopkg.in/yaml.v3"
)

// RenderReport writes one schema-v6 engine report. Registration-only reports
// retain the established Whodis layouts; workstation operations use compact,
// sectioned tables with the same output-format contract.
func RenderReport(writer io.Writer, report Report, format Format, options RenderOptions) error {
	if report.Operation == OperationRegistration && report.Registration != nil && format != FormatJSON && format != FormatYAML && format != FormatCSV && format != FormatNDJSON {
		return Render(writer, report.Registration.AsLookupResult(report.Subject, report.ObservedAt), format, options)
	}
	switch format {
	case FormatJSON:
		encoder := json.NewEncoder(writer)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	case FormatYAML:
		payload, err := yaml.Marshal(report)
		if err != nil {
			return err
		}
		_, err = writer.Write(payload)
		return err
	case FormatNDJSON:
		return json.NewEncoder(writer).Encode(report)
	case FormatCSV:
		return renderReportCSV(writer, []Report{report})
	case FormatMarkdown:
		_, err := io.WriteString(writer, renderReportMarkdown(report))
		return err
	case FormatRaw:
		return fmt.Errorf("raw output is only available for registration responses")
	case FormatPlain, FormatPretty, FormatTree, FormatGeekBoys:
		options.Width = dashboardWidth(writer, options.Width)
		color := dashboardColor(writer, options.Color) && format != FormatPlain
		_, err := io.WriteString(writer, renderReportTerminal(report, format, options, color))
		return err
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

// RenderBatchReport writes schema-v6 reports in request order.
func RenderBatchReport(writer io.Writer, batch BatchReport, format Format, options RenderOptions) error {
	if format == FormatJSON {
		encoder := json.NewEncoder(writer)
		encoder.SetIndent("", "  ")
		return encoder.Encode(batch)
	}
	if format == FormatYAML {
		payload, err := yaml.Marshal(batch)
		if err != nil {
			return err
		}
		_, err = writer.Write(payload)
		return err
	}
	if format == FormatNDJSON {
		encoder := json.NewEncoder(writer)
		for _, report := range batch.Reports {
			if err := encoder.Encode(report); err != nil {
				return err
			}
		}
		return nil
	}
	if format == FormatCSV {
		return renderReportCSV(writer, batch.Reports)
	}
	for index, report := range batch.Reports {
		if index > 0 {
			if _, err := io.WriteString(writer, "\n"); err != nil {
				return err
			}
		}
		if err := RenderReport(writer, report, format, options); err != nil {
			return err
		}
	}
	return nil
}

// ReportCSVHeader returns the canonical CSV column headers for schema-v6 reports.
func ReportCSVHeader() []string {
	return []string{"TARGET", "KIND", "REGISTRATION_DOMAIN", "OPERATION", "PROTOCOL", "AUTHORITY", "REGISTRAR", "REGISTRY", "REGISTERED", "UPDATED", "EXPIRES", "DNSSEC", "STATUS", "NAMESERVERS", "DNS_RECORDS", "FINDINGS", "ERRORS", "OBSERVED_AT", "STACK_SUMMARY", "TECHNOLOGIES", "NETWORK_PROVIDER", "DNS_PROVIDER", "MAIL_PROVIDER", "RELATED_COUNT", "HOMEPAGE_URL", "HOMEPAGE_STATUS", "HOMEPAGE_SUMMARY", "TLS_VERIFIED", "TLS_EXPIRES", "MAIL_AUTH", "CLOUD_RANGES", "RPKI_STATUS", "SECURITY_TXT"}
}

// ReportCSVRow formats one schema-v6 report into CSV columns matching ReportCSVHeader.
func ReportCSVRow(report Report) []string {
	row := make([]string, len(ReportCSVHeader()))
	row[0], row[1], row[2], row[3] = report.Subject.Canonical, string(report.Subject.Kind), report.Subject.RegistrationDomain, string(report.Operation)
	row[17] = report.ObservedAt.UTC().Format(time.RFC3339)
	if registration := report.Registration; registration != nil {
		row[4], row[5] = string(registration.Route.Protocol), registration.Route.Endpoint
		object := registration.Object
		row[6], row[7] = object.Registrar, object.Registry
		row[8] = strings.Join(eventValues(object.Events, "registration", "registered", "creation", "created"), "; ")
		row[9] = strings.Join(eventValues(object.Events, "last changed", "last update", "updated", "changed"), "; ")
		row[10] = strings.Join(eventValues(object.Events, "expiration", "expiry", "expires"), "; ")
		row[11], row[12], row[13] = object.DNSSEC, strings.Join(object.Status, "; "), strings.Join(object.Nameservers, "; ")
	}
	row[14] = strconv.Itoa(reportDNSRecordCount(report))
	findings := uniqueReportFindings(report)
	findingValues := make([]string, 0, len(findings))
	for _, finding := range findings {
		findingValues = append(findingValues, string(finding.Severity)+": "+finding.Title)
	}
	row[15] = strings.Join(findingValues, "; ")
	errorValues := make([]string, 0, len(report.Errors))
	for _, operationError := range report.Errors {
		errorValues = append(errorValues, string(operationError.Operation)+"/"+string(operationError.Kind)+": "+operationError.Message)
	}
	row[16] = strings.Join(errorValues, "; ")
	if investigation := report.Investigation; investigation != nil {
		row[18] = investigation.Summary
		var technologies, networkProviders, dnsProviders, mailProviders []string
		for _, component := range investigation.Components {
			technologies = append(technologies, string(component.Category)+":"+technologyDisplay(component))
			switch component.Category {
			case StackNetwork:
				networkProviders = append(networkProviders, component.Name)
			case StackDNS:
				dnsProviders = append(dnsProviders, component.Name)
			case StackMail:
				mailProviders = append(mailProviders, component.Name)
			}
		}
		row[19] = strings.Join(uniqueStrings(technologies), "; ")
		row[20] = strings.Join(uniqueStrings(networkProviders), "; ")
		row[21] = strings.Join(uniqueStrings(dnsProviders), "; ")
		row[22] = strings.Join(uniqueStrings(mailProviders), "; ")
		relatedCount := max(investigation.RelatedTotal, len(investigation.Related))
		row[23] = strconv.Itoa(relatedCount)
		if homepage := investigation.Homepage; homepage != nil {
			row[24] = homepage.URL
			row[25] = strconv.Itoa(homepage.Status)
			row[26] = homepageSummary(homepage)
		}
	}
	row[27], row[28] = reportTLSCSVValues(report)
	row[29] = reportMailAuthCSVValue(report)
	row[30] = reportCloudRangesCSVValue(report)
	row[31] = reportRPKIStatusCSVValue(report)
	row[32] = reportSecurityTxtCSVValue(report)
	for index, cell := range row {
		row[index] = sanitizeSpreadsheetCell(cell)
	}
	return row
}

func sanitizeSpreadsheetCell(cell string) string {
	if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
		return "'" + cell
	}
	return cell
}

func writeSpreadsheetSafeCSVRow(writer *csv.Writer, cells []string) error {
	sanitized := append([]string(nil), cells...)
	for index, cell := range sanitized {
		sanitized[index] = sanitizeSpreadsheetCell(cell)
	}
	return writer.Write(sanitized)
}

func reportTLSCSVValues(report Report) (verified, expires string) {
	if report.Diagnosis == nil {
		return "", ""
	}
	var verifiedValues, expiryValues []string
	appendProbe := func(probe *TLSProbe) {
		if probe == nil {
			return
		}
		verifiedValues = appendUniqueFold(verifiedValues, strconv.FormatBool(probe.Verified))
		if value := formatReportTime(probe.NotAfter); value != "" {
			expiryValues = appendUniqueFold(expiryValues, value)
		}
	}
	for index := range report.Diagnosis.TLS {
		appendProbe(&report.Diagnosis.TLS[index])
	}
	for index := range report.Diagnosis.Mail {
		appendProbe(report.Diagnosis.Mail[index].TLS)
	}
	return strings.Join(verifiedValues, "; "), strings.Join(expiryValues, "; ")
}

func reportMailAuthCSVValue(report Report) string {
	if report.Diagnosis == nil {
		return ""
	}
	diagnosis := report.Diagnosis
	parts := make([]string, 0, 5)
	if spf := diagnosis.SPF; spf != nil {
		parts = append(parts, fmt.Sprintf("spf lookups=%d void=%d permerror=%t", spf.Lookups, spf.VoidLookups, spf.PermError))
	}
	if dmarc := diagnosis.DMARC; dmarc != nil {
		fields := make([]string, 0, 2)
		if dmarc.Policy != "" {
			fields = append(fields, "p="+dmarc.Policy)
		}
		if dmarc.SubdomainPolicy != "" {
			fields = append(fields, "sp="+dmarc.SubdomainPolicy)
		}
		if len(fields) > 0 {
			parts = append(parts, "dmarc "+strings.Join(fields, " "))
		}
	}
	if mode, _, _ := firstMTAStsPolicyFields(diagnosis); mode != "" {
		parts = append(parts, "mta-sts mode="+mode)
	}
	if len(diagnosis.TLSA) > 0 {
		parts = append(parts, fmt.Sprintf("dane tlsa=%d", len(diagnosis.TLSA)))
	}
	if diagnosis.NullMX {
		parts = append(parts, "null-mx")
	}
	return strings.Join(parts, "; ")
}

func reportCloudRangesCSVValue(report Report) string {
	if report.Investigation == nil {
		return ""
	}
	values := make([]string, 0, len(report.Investigation.Networks))
	for _, network := range report.Investigation.Networks {
		parts := uniqueFold(nonEmpty(network.CloudService, network.CloudProvider, network.CloudRegion, network.CloudPrefix))
		if len(parts) > 0 {
			values = appendUniqueFold(values, strings.Join(parts, "/"))
		}
	}
	return strings.Join(values, "; ")
}

func reportRPKIStatusCSVValue(report Report) string {
	if report.Investigation == nil {
		return ""
	}
	var values []string
	for _, network := range report.Investigation.Networks {
		values = appendUniqueFold(values, network.RPKIStatus)
	}
	return strings.Join(values, "; ")
}

func reportSecurityTxtCSVValue(report Report) string {
	if report.Investigation == nil || report.Investigation.SecurityTxt == nil {
		return ""
	}
	profile := report.Investigation.SecurityTxt
	parts := make([]string, 0, 3)
	if len(profile.Contact) > 0 {
		parts = append(parts, "contacts "+strings.Join(profile.Contact, ", "))
	}
	if !profile.Expires.IsZero() {
		parts = append(parts, "expires "+profile.Expires.UTC().Format(time.RFC3339))
	}
	if len(parts) == 0 {
		parts = append(parts, "present")
	}
	return strings.Join(parts, "; ")
}

func renderReportCSV(writer io.Writer, reports []Report) error {
	csvWriter := csv.NewWriter(writer)
	if err := csvWriter.Write(ReportCSVHeader()); err != nil {
		return err
	}
	for _, report := range reports {
		if err := writeSpreadsheetSafeCSVRow(csvWriter, ReportCSVRow(report)); err != nil {
			return err
		}
	}
	csvWriter.Flush()
	return csvWriter.Error()
}

func reportDNSRecordCount(report Report) int {
	var records []DNSRecord
	collectResult := func(result *DNSOperationResult) {
		if result == nil {
			return
		}
		if result.Inventory != nil {
			records = append(records, result.Inventory.Records...)
		}
		for _, message := range result.Messages {
			records = append(records, message.Answer...)
			records = append(records, message.Authority...)
			records = append(records, message.Additional...)
		}
		if result.Transfer != nil {
			records = append(records, result.Transfer.Records...)
		}
		for _, measurement := range result.Remote {
			records = append(records, measurement.Answers...)
		}
	}
	collectResult(report.DNS)
	if report.Diagnosis != nil {
		collectResult(report.Diagnosis.DNS)
		collectResult(report.Diagnosis.Delegation)
	}
	return len(uniqueDNSRecords(records))
}

func uniqueReportFindings(report Report) []Finding {
	all := append([]Finding(nil), report.Findings...)
	if report.Diagnosis != nil {
		all = append(all, report.Diagnosis.Findings...)
	}
	seen := make(map[string]bool, len(all))
	result := make([]Finding, 0, len(all))
	for _, finding := range all {
		key := finding.ID + "\x00" + string(finding.Severity) + "\x00" + finding.Title + "\x00" + finding.Summary
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, finding)
	}
	return result
}

func findingEvidenceExcerpt(finding Finding) string {
	parts := make([]string, 0, len(finding.Evidence)+1)
	if len(finding.EvidenceRefs) > 0 {
		parts = append(parts, "refs "+strings.Join(finding.EvidenceRefs, ", "))
	}
	keys := make([]string, 0, len(finding.Evidence))
	for key := range finding.Evidence {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value := safeText(finding.Evidence[key])
		if runewidth.StringWidth(value) > 96 {
			value = runewidth.Truncate(value, 95, "") + "…"
		}
		parts = append(parts, key+"="+value)
	}
	return strings.Join(parts, "; ")
}

func styleReportTerminalOutput(output string, color bool) string {
	if !color {
		return output
	}
	lines := strings.Split(output, "\n")
	geekHeaderLines := geekBoysHeaderLineCount(lines)
	var tableSection string
	var treeSection string
	tablePending := false
	tableActive := false
	tableHeaderNext := false
	var tableBoundaries []int
	treeDNSSECHeader := false
	for index, line := range lines {
		trimmed := strings.TrimSpace(line)
		if index < geekHeaderLines {
			if index == 0 || index == geekHeaderLines-1 {
				lines[index] = dashboardBorder(line, true)
			} else {
				lines[index] = dashboardTitle(line, true)
			}
			continue
		}
		if trimmed == "" {
			tableActive = false
			tableBoundaries = nil
			continue
		}
		if reportBorderOnly(line) {
			lines[index] = dashboardBorder(line, true)
			if tableActive && tableHeaderNext {
				tableHeaderNext = false
			}
			if tablePending {
				tableActive = true
				tableHeaderNext = true
				tablePending = false
				tableBoundaries = reportTableBorderPositions(line)
			}
			continue
		}
		if heading, ok := reportTreeHeading(line); ok {
			treeSection = heading
			treeDNSSECHeader = false
			tableActive = false
			tableBoundaries = nil
			lines[index] = dashboardTitle(line, true)
			continue
		}
		if trimmed == "Registration" {
			lines[index] = dashboardTitle(line, true)
			continue
		}
		if reportTableHeading(lines, index) {
			tableSection = trimmed
			tablePending = true
			tableActive = false
			tableBoundaries = nil
			lines[index] = dashboardTitle(line, true)
			continue
		}
		if index == 0 {
			lines[index] = dashboardTitle(line, true)
			continue
		}
		if tableActive && isReportTableRow(line) {
			if tableHeaderNext {
				continue
			}
			if tableSection == "Partial errors" {
				lines[index] = paint(line, "38;5;196", "", "")
			} else {
				lines[index] = colorReportTableRow(line, tableSection, tableBoundaries)
			}
			continue
		}
		if treeSection != "" {
			lines[index] = colorReportTreeLine(line, treeSection, &treeDNSSECHeader)
		}
	}
	return strings.Join(lines, "\n")
}

func geekBoysHeaderLineCount(lines []string) int {
	if len(lines) < 3 || !reportASCIIBorder(lines[0]) {
		return 0
	}
	end := 1
	for end < len(lines) && strings.HasPrefix(lines[end], "|") && strings.HasSuffix(lines[end], "|") {
		end++
	}
	if end > 1 && end < len(lines) && reportASCIIBorder(lines[end]) {
		return end + 1
	}
	return 0
}

func reportASCIIBorder(line string) bool {
	return strings.HasPrefix(line, "+") && strings.HasSuffix(line, "+") && reportBorderOnly(line)
}

func reportTreeHeading(line string) (string, bool) {
	for _, prefix := range []string{"├── ", "└── "} {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix)), true
		}
	}
	return "", false
}

func reportTableHeading(lines []string, index int) bool {
	line := strings.TrimSpace(lines[index])
	if line == "" || strings.ContainsAny(line, "┌┐└┘├┤│+|") {
		return false
	}
	if index != 0 && strings.TrimSpace(lines[index-1]) != "" {
		return false
	}
	if index+1 >= len(lines) {
		return false
	}
	next := strings.TrimSpace(lines[index+1])
	return strings.HasPrefix(next, "┌") || strings.HasPrefix(next, "+")
}

func reportBorderOnly(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	return strings.Trim(trimmed, "═─┌┬┐├┼┤└┴┘│=+-| ") == ""
}

func isReportTableRow(line string) bool {
	return (strings.HasPrefix(line, "│") && strings.HasSuffix(line, "│")) || (strings.HasPrefix(line, "|") && strings.HasSuffix(line, "|"))
}

func reportTableBorderPositions(line string) []int {
	var positions []int
	for index, character := range []rune(line) {
		switch character {
		case '┌', '┬', '┐', '+':
			positions = append(positions, index)
		}
	}
	return positions
}

func splitReportTableRow(line string, boundaries []int) ([]string, string, bool) {
	separator := ""
	switch {
	case strings.HasPrefix(line, "│") && strings.HasSuffix(line, "│"):
		separator = "│"
	case strings.HasPrefix(line, "|") && strings.HasSuffix(line, "|"):
		separator = "|"
	default:
		return nil, "", false
	}
	if len(boundaries) < 2 {
		return nil, "", false
	}
	positions := make([]int, len(boundaries))
	found := 0
	displayColumn := 0
	for byteIndex, character := range line {
		if found < len(boundaries) && displayColumn == boundaries[found] {
			if string(character) != separator {
				return nil, "", false
			}
			positions[found] = byteIndex
			found++
		}
		displayColumn += runewidth.RuneWidth(character)
	}
	if found != len(boundaries) {
		return nil, "", false
	}
	cells := make([]string, 0, len(boundaries)-1)
	for index := 0; index < len(boundaries)-1; index++ {
		start := positions[index] + len(separator)
		end := positions[index+1]
		if start > end {
			return nil, "", false
		}
		cells = append(cells, line[start:end])
	}
	return cells, separator, true
}

func colorReportTableRow(line, section string, boundaries []int) string {
	cells, separator, ok := splitReportTableRow(line, boundaries)
	if !ok || len(cells) != 4 {
		return line
	}
	switch {
	case section == "Findings":
		cells[0] = colorReportSeverityCell(cells[0])
	case strings.HasPrefix(section, "DNS ") && strings.TrimSpace(cells[0]) == "Header":
		cells[1] = colorReportDNSSECStateCell(cells[1])
	default:
		return line
	}
	return separator + strings.Join(cells, separator) + separator
}

func reportSeverityColor(value string) (string, bool) {
	switch strings.ToUpper(value) {
	case "PASS":
		return "38;5;42", true
	case "INFO":
		return "38;5;45", true
	case "WARNING":
		return "38;5;220", true
	case "ERROR":
		return "38;5;196", true
	default:
		return "", false
	}
}

func colorReportSeverityCell(cell string) string {
	value := strings.TrimSpace(cell)
	color, ok := reportSeverityColor(value)
	if !ok {
		return cell
	}
	index := strings.Index(cell, value)
	if index < 0 {
		return cell
	}
	return cell[:index] + paint(value, color, "", "1") + cell[index+len(value):]
}

func reportDNSSECStateColor(state string) (string, bool) {
	switch strings.ToLower(state) {
	case "secure":
		return "38;5;42", true
	case "insecure":
		return "38;5;220", true
	case "bogus":
		return "38;5;196", true
	default:
		return "", false
	}
}

func colorReportDNSSECStateCell(cell string) string {
	trimmed := strings.TrimSpace(cell)
	separator := strings.LastIndex(trimmed, "·")
	if separator < 0 {
		return cell
	}
	state := strings.TrimSpace(trimmed[separator+len("·"):])
	color, ok := reportDNSSECStateColor(state)
	if !ok || state == "" {
		return cell
	}
	index := strings.LastIndex(cell, state)
	if index < 0 {
		return cell
	}
	return cell[:index] + paint(state, color, "", "1") + cell[index+len(state):]
}

func reportTreeRowContent(line string) (string, bool) {
	for _, prefix := range []string{"│   ├── ", "│   └── "} {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix), true
		}
	}
	return "", false
}

func colorReportTreeLine(line, section string, dnssecHeader *bool) string {
	content, rowStart := reportTreeRowContent(line)
	if rowStart {
		*dnssecHeader = strings.HasPrefix(section, "DNS ") && content == "Section: Header"
	}
	if section == "Partial errors" {
		return paint(line, "38;5;196", "", "")
	}
	if section == "Findings" {
		return colorReportTreeSeverityLine(line)
	}
	if *dnssecHeader && strings.HasPrefix(section, "DNS ") {
		return colorReportTreeDNSSECStateLine(line)
	}
	return line
}

func colorReportTreeSeverityLine(line string) string {
	content, ok := reportTreeRowContent(line)
	if !ok {
		return line
	}
	value := strings.TrimSpace(strings.TrimPrefix(content, "Result: "))
	color, valid := reportSeverityColor(value)
	if !valid {
		return line
	}
	index := strings.LastIndex(line, value)
	if index < 0 {
		return line
	}
	return line[:index] + paint(value, color, "", "1") + line[index+len(value):]
}

func colorReportTreeDNSSECStateLine(line string) string {
	const label = "Name/status: "
	index := strings.Index(line, label)
	if index < 0 {
		return line
	}
	valueStart := index + len(label)
	return line[:valueStart] + colorReportDNSSECStateCell(line[valueStart:])
}

func renderReportTerminal(report Report, format Format, options RenderOptions, color bool) string {
	var builder strings.Builder
	title := strings.ToUpper(string(report.Operation)) + " · " + report.Subject.Canonical
	width := options.Width
	if format == FormatTree {
		fmt.Fprintln(&builder, title)
		width = -width
	} else {
		fmt.Fprintln(&builder, title)
		fmt.Fprintln(&builder, strings.Repeat("═", max(1, runewidth.StringWidth(title))))
	}
	if report.Registration != nil {
		if format == FormatTree {
			fmt.Fprintln(&builder, "\n├── Registration")
			for _, line := range strings.Split(strings.TrimSuffix(renderPlain(report.Registration.AsLookupResult(report.Subject, report.ObservedAt)), "\n"), "\n") {
				if strings.TrimSpace(line) != "" {
					fmt.Fprintln(&builder, "│   "+line)
				}
			}
		} else {
			fmt.Fprintln(&builder, "\nRegistration")
			builder.WriteString(renderPlain(report.Registration.AsLookupResult(report.Subject, report.ObservedAt)))
		}
	}
	if report.DNS != nil {
		renderDNSReport(&builder, report.DNS, width)
	}
	if report.Investigation != nil {
		renderInvestigationReport(&builder, report.Investigation, width)
	}
	if findings := uniqueReportFindings(report); len(findings) > 0 {
		var rows [][]string
		for _, finding := range findings {
			rows = append(rows, []string{strings.ToUpper(string(finding.Severity)), finding.Title, finding.Summary, findingEvidenceExcerpt(finding)})
		}
		writeReportTable(&builder, "Findings", []string{"Result", "Check", "Summary", "Evidence"}, rows, width)
	}
	if report.Diagnosis != nil {
		renderDiagnosisReport(&builder, report.Diagnosis, width)
	}
	if len(report.Errors) > 0 {
		rows := make([][]string, 0, len(report.Errors))
		for _, operationError := range report.Errors {
			rows = append(rows, []string{string(operationError.Operation), string(operationError.Kind), operationError.Message})
		}
		writeReportTable(&builder, "Partial errors", []string{"Operation", "Kind", "Message"}, rows, width)
	}
	output := builder.String()
	if format == FormatPlain || format == FormatGeekBoys {
		output = strings.NewReplacer(
			"═", "=", "─", "-", "┌", "+", "┬", "+", "┐", "+",
			"├", "+", "┼", "+", "┤", "+", "└", "+", "┴", "+", "┘", "+", "│", "|",
		).Replace(output)
	}
	if format == FormatGeekBoys {
		output = renderGeekBoysReportHeader(output, options.Width)
	}
	return styleReportTerminalOutput(output, color)
}

func renderGeekBoysReportHeader(output string, width int) string {
	lines := strings.Split(output, "\n")
	if len(lines) < 2 || width < 4 {
		return output
	}
	title := strings.ReplaceAll(lines[0], "·", "-")
	innerWidth := width - 4
	chunks := wrapReportCell(title, innerWidth)
	frame := make([]string, 0, len(chunks)+2)
	frame = append(frame, "+"+strings.Repeat("-", width-2)+"+")
	for _, chunk := range chunks {
		frame = append(frame, "| "+padDashboardText(chunk, innerWidth)+" |")
	}
	frame = append(frame, "+"+strings.Repeat("-", width-2)+"+")
	return strings.Join(append(frame, lines[2:]...), "\n")
}

func securityTxtRows(profile *SecurityTxtProfile) [][]string {
	if profile == nil {
		return nil
	}
	rows := [][]string{{"URL", profile.URL}}
	if len(profile.Contact) > 0 {
		rows = append(rows, []string{"Contacts", strings.Join(profile.Contact, ", ")})
	}
	if !profile.Expires.IsZero() {
		rows = append(rows, []string{"Expires", profile.Expires.UTC().Format(time.RFC3339)})
	}
	for _, field := range []struct {
		label  string
		values []string
	}{
		{"Encryption", profile.Encryption}, {"Acknowledgments", profile.Acknowledgments}, {"Preferred languages", profile.PreferredLanguages},
		{"Canonical", profile.Canonical}, {"Policy", profile.Policy}, {"Hiring", profile.Hiring},
	} {
		if len(field.values) > 0 {
			rows = append(rows, []string{field.label, strings.Join(field.values, ", ")})
		}
	}
	return rows
}

func networkSecurityRows(networks []NetworkObservation) [][]string {
	rows := make([][]string, 0, len(networks))
	for _, network := range networks {
		cloud := strings.Join(uniqueFold(nonEmpty(network.CloudService, network.CloudProvider, network.CloudRegion, network.CloudPrefix)), " / ")
		if network.CloudSource != "" && cloud != "" {
			cloud += " (" + network.CloudSource + ")"
		}
		origin := network.OriginASN
		if network.OriginSource != "" && origin != "" {
			origin += " (" + network.OriginSource + ")"
		}
		if strings.TrimSpace(network.FCrDNS) == "" && strings.TrimSpace(cloud) == "" && strings.TrimSpace(origin) == "" && strings.TrimSpace(network.RPKIStatus) == "" {
			continue
		}
		rows = append(rows, []string{network.Address, network.FCrDNS, cloud, origin, network.RPKIStatus})
	}
	return rows
}

func renderInvestigationReport(builder *strings.Builder, report *InvestigationReport, width int) {
	if report == nil {
		return
	}
	writeReportTable(builder, "Stack summary", []string{"Domain", "Profile"}, [][]string{{report.Domain, report.Summary}}, width)
	if rows := securityTxtRows(report.SecurityTxt); len(rows) > 0 {
		writeReportTable(builder, "security.txt", []string{"Aspect", "Observation"}, rows, width)
	}
	if homepage := report.Homepage; homepage != nil {
		writeReportTable(builder, "Homepage observations", []string{"Area", "Observation"}, homepageObservationRows(homepage), width)
	}
	if len(report.Components) > 0 {
		rows := make([][]string, 0, len(report.Components))
		for _, component := range report.Components {
			var evidence []string
			for _, observation := range component.Evidence {
				item := strings.TrimSpace(observation.Source + " " + observation.Field + ": " + observation.Value)
				evidence = append(evidence, item)
			}
			if component.EvidenceTotal > len(component.Evidence) {
				evidence = append(evidence, fmt.Sprintf("+%d more evidence signals", component.EvidenceTotal-len(component.Evidence)))
			}
			rows = append(rows, []string{strings.ReplaceAll(string(component.Category), "_", " "), technologyDisplay(component), componentRole(component), componentConfidence(component), strings.Join(evidence, "; ")})
		}
		writeReportTable(builder, "Detected stack", []string{"Layer", "Technology", "Role", "Confidence", "Evidence"}, rows, width)
	}
	if len(report.Networks) > 0 {
		rows := make([][]string, 0, len(report.Networks))
		for _, network := range report.Networks {
			owner := network.Operator
			if owner == "" {
				owner = network.NetworkName
			}
			rows = append(rows, []string{network.Address, network.Provider, owner, strings.Join(network.PTR, ", "), strings.Join(network.CIDR, ", ")})
		}
		writeReportTable(builder, "Network attribution", []string{"Address", "Provider", "Registered operator", "PTR", "CIDR"}, rows, width)
		writeReportTable(builder, "Network security attribution", []string{"Address", "FCrDNS", "Cloud service/region/prefix", "Origin ASN", "RPKI"}, networkSecurityRows(report.Networks), width)
	}
	if len(report.Related) > 0 {
		rows := make([][]string, 0, len(report.Related))
		for _, related := range report.Related {
			observed := formatInvestigationRange(related.FirstSeen, related.LastSeen)
			rows = append(rows, []string{related.Hostname, related.Address, observed, strings.ToUpper(string(related.Current)), strings.Join(related.CurrentValues, ", "), related.Provider})
		}
		title := "Related domains (passive observations, not ownership claims)"
		if report.RelatedTotal > len(report.Related) {
			title = fmt.Sprintf("Related domains — showing %d of %d passive observations", len(report.Related), report.RelatedTotal)
		}
		writeReportTable(builder, title, []string{"Hostname", "Observed IP", "Seen", "Now", "Current DNS", "Source"}, rows, width)
	}
	if links := allInvestigationLinks(report); len(links) > 0 {
		rows := make([][]string, 0, len(links))
		for _, link := range links {
			rows = append(rows, []string{link.Label, link.Type, link.Value, link.URL})
		}
		writeReportTable(builder, "Research links (open manually)", []string{"Service", "Type", "Target", "URL"}, rows, width)
	}
	if len(report.Warnings) > 0 {
		rows := make([][]string, 0, len(report.Warnings))
		for _, warning := range report.Warnings {
			rows = append(rows, []string{warning})
		}
		writeReportTable(builder, "Investigation notes", []string{"Note"}, rows, width)
	}
}

func allInvestigationLinks(report *InvestigationReport) []InvestigationLink {
	if report == nil {
		return nil
	}
	links := append([]InvestigationLink(nil), report.Links...)
	for _, network := range report.Networks {
		links = append(links, network.Links...)
	}
	seen := make(map[string]bool, len(links))
	result := make([]InvestigationLink, 0, len(links))
	for _, link := range links {
		if link.URL == "" || seen[link.URL] {
			continue
		}
		seen[link.URL] = true
		result = append(result, link)
	}
	return result
}

func technologyDisplay(component StackComponent) string {
	if strings.TrimSpace(component.Version) == "" {
		return component.Name
	}
	return component.Name + " " + component.Version
}

func componentRole(component StackComponent) string {
	if component.Parent == "" {
		return component.Role
	}
	if component.Role == "" {
		return component.Parent
	}
	return component.Role + " · " + component.Parent
}

func componentConfidence(component StackComponent) string {
	value := strings.ToUpper(string(component.Confidence))
	if len(component.Basis) > 0 {
		value += " (" + strings.Join(component.Basis, ", ") + ")"
	}
	return value
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func formatInvestigationRange(first, last time.Time) string {
	if first.IsZero() {
		return formatReportTime(last)
	}
	if last.IsZero() || first.Equal(last) {
		return formatReportTime(first)
	}
	return formatReportTime(first) + " – " + formatReportTime(last)
}

func dnssecHygieneRows(hygiene *DNSSECHygiene) [][]string {
	if hygiene == nil {
		return nil
	}
	var rows [][]string
	if strings.TrimSpace(hygiene.CDSConsistency) != "" {
		rows = append(rows, []string{"CDS consistency", hygiene.CDSConsistency})
	}
	if len(hygiene.WeakAlgorithms) > 0 {
		rows = append(rows, []string{"Weak algorithms", strings.Join(hygiene.WeakAlgorithms, ", ")})
	}
	if len(hygiene.WeakDSDigests) > 0 {
		rows = append(rows, []string{"Weak DS digests", strings.Join(hygiene.WeakDSDigests, ", ")})
	}
	if hygiene.MaxNSEC3Iterations > 0 || hygiene.ExcessiveNSEC3Iterations {
		rows = append(rows, []string{"NSEC3 iterations", fmt.Sprintf("maximum %d · excessive %s", hygiene.MaxNSEC3Iterations, yesNo(hygiene.ExcessiveNSEC3Iterations))})
	}
	if len(hygiene.NearExpirySignatures) > 0 {
		rows = append(rows, []string{"Near-expiry signatures", strings.Join(hygiene.NearExpirySignatures, "; ")})
	}
	for _, finding := range hygiene.Findings {
		rows = append(rows, []string{"Finding " + finding.ID, strings.TrimSpace(finding.Title + " — " + finding.Summary)})
	}
	return rows
}

func delegationHealthRows(health *DelegationHealth) [][]string {
	if health == nil {
		return nil
	}
	rows := [][]string{
		{"Zone", health.Zone},
		{"Parent NS", fmt.Sprintf("%d · %s", len(health.ParentNS), strings.Join(health.ParentNS, ", "))},
		{"Child NS", fmt.Sprintf("%d · %s", len(uniqueStrings(health.ChildNS)), strings.Join(uniqueStrings(health.ChildNS), ", "))},
		{"Glue", delegationAddressMapSummary(health.Glue)},
		{"Authoritative addresses", delegationAddressMapSummary(health.Addresses)},
		{"SOA serials", delegationSerialSummary(health.SOASerials)},
		{"Lame servers", strings.Join(uniqueStrings(health.LameServers), ", ")},
		{"TCP failures", strings.Join(uniqueStrings(health.TCPFailures), ", ")},
		{"IPv6 available", yesNo(health.IPv6Available)},
		{"Prefix diversity", fmt.Sprintf("%d prefixes · %s", len(uniqueStrings(health.Prefixes)), strings.Join(uniqueStrings(health.Prefixes), ", "))},
	}
	filtered := rows[:0]
	for _, row := range rows {
		if strings.TrimSpace(strings.TrimSuffix(row[1], " · ")) != "" && row[1] != "0 · " && row[1] != "0 prefixes · " {
			filtered = append(filtered, row)
		}
	}
	rows = filtered
	for _, finding := range health.Findings {
		rows = append(rows, []string{"Finding " + finding.ID, strings.TrimSpace(finding.Title + " — " + finding.Summary)})
	}
	return rows
}

func delegationAddressMapSummary(values map[string][]string) string {
	if len(values) == 0 {
		return ""
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+strings.Join(values[key], ","))
	}
	return strings.Join(parts, "; ")
}

func delegationSerialSummary(values map[string]uint32) string {
	if len(values) == 0 {
		return ""
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", key, values[key]))
	}
	return strings.Join(parts, "; ")
}

func consensusGroupRows(result *DNSOperationResult) [][]string {
	if result == nil {
		return nil
	}
	rows := make([][]string, 0, len(result.ConsensusGroups))
	for _, group := range result.ConsensusGroups {
		question := strings.TrimSpace(group.Name + " " + group.Type + " " + group.Class)
		rows = append(rows, []string{question, strings.Join(group.Answers, "; "), strings.Join(group.Resolvers, ", "), yesNo(group.Selected)})
	}
	return rows
}

func renderDNSReport(builder *strings.Builder, result *DNSOperationResult, width int) {
	if rows := dnssecHygieneRows(result.DNSSECHygiene); len(rows) > 0 {
		writeReportTable(builder, "DNSSEC hygiene", []string{"Aspect", "Observation"}, rows, width)
	}
	if rows := delegationHealthRows(result.DelegationHealth); len(rows) > 0 {
		writeReportTable(builder, "Delegation health", []string{"Aspect", "Observation"}, rows, width)
	}
	if rows := consensusGroupRows(result); len(rows) > 0 {
		title := "Resolver consensus"
		if result.ConsensusSplit {
			title += " — consensus split detected"
		}
		writeReportTable(builder, title, []string{"Question", "Answers", "Resolvers", "Selected"}, rows, width)
	}
	if result.Inventory != nil {
		records := uniqueDNSRecords(result.Inventory.Records)
		rows := make([][]string, 0, len(records))
		for _, record := range records {
			rows = append(rows, []string{record.Name, record.Type, strconv.FormatUint(uint64(record.TTL), 10), record.Value})
		}
		writeReportTable(builder, "DNS inventory", []string{"Name", "Type", "TTL", "Value"}, rows, width)
	}
	for _, message := range result.Messages {
		title := fmt.Sprintf("DNS %s %s via %s", message.Name, message.Type, message.Resolver)
		if message.Error != "" {
			writeReportTable(builder, title, []string{"Result", "Duration"}, [][]string{{message.Error, message.Duration.String()}}, width)
			continue
		}
		rows := [][]string{{"Header", message.Rcode + " · " + message.DNSSEC, message.Duration.String(), message.Transport}}
		for _, section := range []struct {
			name    string
			records []DNSRecord
		}{{"Answer", message.Answer}, {"Authority", message.Authority}, {"Additional", message.Additional}} {
			for _, record := range section.records {
				rows = append(rows, []string{section.name, record.Name, record.Type, record.Value})
			}
		}
		writeReportTable(builder, title, []string{"Section", "Name/status", "Type/time", "Value/transport"}, rows, width)
	}
	if len(result.Differences) == 0 && result.Mode == "compare" {
		writeReportTable(builder, "Resolver comparison", []string{"Result"}, [][]string{{"Resolvers agree after TTL and order normalization."}}, width)
	} else if len(result.Differences) > 0 {
		var rows [][]string
		for _, difference := range result.Differences {
			query := strings.TrimSpace(difference.Name + " " + difference.Type)
			rows = append(rows, []string{query, difference.Resolver, strings.Join(difference.Missing, "; "), strings.Join(difference.Extra, "; ")})
		}
		writeReportTable(builder, "Resolver differences", []string{"Query", "Resolver", "Missing", "Extra"}, rows, width)
	}
	if len(result.Trace) > 0 {
		var rows [][]string
		for index, hop := range result.Trace {
			status := hop.Rcode
			if hop.Error != "" {
				status = hop.Error
			}
			rows = append(rows, []string{strconv.Itoa(index + 1), hop.Zone, hop.Server, status, strings.Join(hop.Nameservers, ", ")})
		}
		writeReportTable(builder, "Delegation trace", []string{"Hop", "Zone", "Server", "Result", "Nameservers"}, rows, width)
	}
	if result.Transfer != nil {
		var rows [][]string
		for _, record := range result.Transfer.Records {
			rows = append(rows, []string{record.Name, record.Type, strconv.FormatUint(uint64(record.TTL), 10), record.Value})
		}
		writeReportTable(builder, strings.ToUpper(result.Transfer.Method)+" transfer", []string{"Name", "Type", "TTL", "Value"}, rows, width)
	}
	if len(result.Warnings) > 0 {
		var rows [][]string
		for _, warning := range result.Warnings {
			rows = append(rows, []string{warning})
		}
		writeReportTable(builder, "DNS warnings", []string{"Warning"}, rows, width)
	}
	if len(result.Remote) > 0 {
		var rows [][]string
		for _, measurement := range result.Remote {
			answerValues := make([]string, 0, len(measurement.Answers))
			for _, record := range measurement.Answers {
				answerValues = append(answerValues, record.Type+" "+record.Value)
			}
			status := measurement.Status
			if measurement.Error != "" {
				status = measurement.Error
			}
			rows = append(rows, []string{measurement.Location, measurement.Resolver, status, strings.Join(answerValues, "; ")})
		}
		writeReportTable(builder, "Globalping DNS", []string{"Location", "Resolver", "Status", "Answers"}, rows, width)
	}
}

func spfAnalysisRows(analysis *SPFAnalysis) [][]string {
	if analysis == nil {
		return nil
	}
	rows := [][]string{
		{"Lookups", strconv.Itoa(analysis.Lookups)},
		{"Void lookups", strconv.Itoa(analysis.VoidLookups)},
		{"PermError", yesNo(analysis.PermError)},
	}
	if analysis.Error != "" {
		rows = append(rows, []string{"Error", analysis.Error})
	}
	if len(analysis.Terms) > 0 {
		rows = append(rows, []string{"Terms", strings.Join(analysis.Terms, ", ")})
	}
	if len(analysis.UnsafeAll) > 0 {
		rows = append(rows, []string{"Unsafe all mechanisms", strings.Join(analysis.UnsafeAll, ", ")})
	}
	if len(analysis.Unresolved) > 0 {
		rows = append(rows, []string{"Sender-context terms", strings.Join(analysis.Unresolved, ", ")})
	}
	return rows
}

func dmarcAnalysisRows(analysis *DMARCAnalysis) [][]string {
	if analysis == nil {
		return nil
	}
	policyFields := []string{"p=" + analysis.Policy}
	if analysis.SubdomainPolicy != "" {
		policyFields = append(policyFields, "sp="+analysis.SubdomainPolicy)
	}
	policyFields = append(policyFields, "pct="+strconv.Itoa(analysis.Pct))
	rows := [][]string{
		{"Policy", strings.Join(policyFields, " · ")},
		{"Alignment", "DKIM " + analysis.ADKIM + " · SPF " + analysis.ASPF},
	}
	if len(analysis.RUA) > 0 {
		rows = append(rows, []string{"Aggregate reports", strings.Join(analysis.RUA, ", ")})
	}
	if len(analysis.RUF) > 0 {
		rows = append(rows, []string{"Failure reports", strings.Join(analysis.RUF, ", ")})
	}
	if len(analysis.ReportAuth) > 0 {
		hosts := make([]string, 0, len(analysis.ReportAuth))
		for host := range analysis.ReportAuth {
			hosts = append(hosts, host)
		}
		sort.Strings(hosts)
		values := make([]string, 0, len(hosts))
		for _, host := range hosts {
			values = append(values, host+"="+analysis.ReportAuth[host])
		}
		rows = append(rows, []string{"External authorization", strings.Join(values, "; ")})
	}
	if len(analysis.Errors) > 0 {
		rows = append(rows, []string{"Errors", strings.Join(analysis.Errors, "; ")})
	}
	return rows
}

func firstMTAStsPolicyFields(report *DiagnosisReport) (mode, maxAge string, patterns []string) {
	if report == nil {
		return "", "", nil
	}
	for _, policy := range report.Policies["mta_sts_policy"] {
		for _, line := range strings.Split(policy, "\n") {
			key, value, _ := strings.Cut(line, ":")
			value = strings.TrimSpace(value)
			switch strings.TrimSpace(key) {
			case "mode":
				mode = value
			case "max_age":
				maxAge = value
			case "mx":
				if value != "" {
					patterns = append(patterns, value)
				}
			}
		}
		if mode != "" || maxAge != "" || len(patterns) > 0 {
			return mode, maxAge, uniqueStrings(patterns)
		}
	}
	return "", "", nil
}

func mtaStsRows(report *DiagnosisReport) [][]string {
	mode, maxAge, patterns := firstMTAStsPolicyFields(report)
	if mode == "" && maxAge == "" && len(patterns) == 0 {
		return nil
	}
	rows := [][]string{
		{"Mode", mode},
		{"Max age", maxAge},
		{"MX patterns", strings.Join(patterns, ", ")},
	}
	records := diagnosisRecords(report)
	exchangers := mailExchangers(records, report.Domain, len(records))
	if len(exchangers) == 0 {
		rows = append(rows, []string{"MX match", "no published MX"})
		return rows
	}
	matches := make([]string, 0, len(exchangers))
	for _, exchanger := range exchangers {
		matched := false
		for _, pattern := range patterns {
			if stsMatches(exchanger.host, pattern) {
				matched = true
				break
			}
		}
		matches = append(matches, exchanger.host+"="+yesNo(matched))
	}
	rows = append(rows, []string{"MX match", strings.Join(matches, "; ")})
	return rows
}

func tlsaObservationRows(observations []TLSAObservation) [][]string {
	rows := make([][]string, 0, len(observations))
	for _, observation := range observations {
		matched := "unknown"
		if observation.Matched != nil {
			matched = yesNo(*observation.Matched)
		}
		parameters := fmt.Sprintf("usage=%d selector=%d matching=%d", observation.Usage, observation.Selector, observation.MatchingType)
		rows = append(rows, []string{observation.Name, yesNo(observation.Present), parameters, yesNo(observation.Authenticated), matched, observation.Error})
	}
	return rows
}

func hstsSummary(probe HTTPProbe) string {
	if probe.HSTSMaxAge == nil {
		return "not observed"
	}
	parts := []string{fmt.Sprintf("max-age %d", *probe.HSTSMaxAge)}
	if probe.HSTSIncludeSubDomains {
		parts = append(parts, "includeSubDomains")
	}
	if probe.HSTSPreload {
		parts = append(parts, "preload")
	}
	return strings.Join(parts, " · ")
}

func altSvcSummary(probe HTTPProbe) string {
	if probe.HTTP3 {
		return "HTTP/3 advertised"
	}
	return "not observed"
}

func tlsReportRows(probes []TLSProbe) [][]string {
	rows := make([][]string, 0, len(probes))
	for _, probe := range probes {
		rows = append(rows, []string{
			probe.ServerName,
			yesNo(probe.Verified),
			probe.Version,
			probe.ALPN,
			probe.Issuer,
			probe.Subject,
			strconv.Itoa(len(probe.DNSNames)),
			fmt.Sprintf("OCSP %s · SCT %d", yesNo(probe.OCSPStapled), probe.SCTCount),
			formatReportTime(probe.NotAfter),
			probe.Error,
		})
	}
	return rows
}

func remoteProbeRows(probes []RemoteProbeMeasurement) [][]string {
	rows := make([][]string, 0, len(probes))
	for _, probe := range probes {
		kind := firstNonEmpty(probe.Type, "probe")
		summary := firstNonEmpty(probe.Error, probe.Raw)
		if summary == "" && len(probe.Answers) > 0 {
			answers := make([]string, 0, len(probe.Answers))
			for _, answer := range probe.Answers {
				answers = append(answers, answer.Type+" "+answer.Value)
			}
			summary = strings.Join(answers, "; ")
		}
		if probe.StatusCode != 0 {
			summary = strings.TrimSpace("HTTP " + strconv.Itoa(probe.StatusCode) + " " + summary)
		}
		rows = append(rows, []string{kind, firstNonEmpty(probe.Location, probe.Probe), probe.Status, probe.Duration.String(), summary})
	}
	return rows
}

func renderDiagnosisReport(builder *strings.Builder, report *DiagnosisReport, width int) {
	if report.DNS != nil {
		renderDNSReport(builder, report.DNS, width)
	}
	if report.Delegation != nil {
		renderDNSReport(builder, report.Delegation, width)
	}
	if rows := spfAnalysisRows(report.SPF); len(rows) > 0 {
		writeReportTable(builder, "SPF analysis", []string{"Aspect", "Observation"}, rows, width)
	}
	if rows := dmarcAnalysisRows(report.DMARC); len(rows) > 0 {
		writeReportTable(builder, "DMARC policy", []string{"Aspect", "Observation"}, rows, width)
	}
	if rows := mtaStsRows(report); len(rows) > 0 {
		writeReportTable(builder, "MTA-STS", []string{"Aspect", "Observation"}, rows, width)
	}
	if rows := tlsaObservationRows(report.TLSA); len(rows) > 0 {
		writeReportTable(builder, fmt.Sprintf("DANE TLSA · %d observations", len(report.TLSA)), []string{"Owner", "Present", "Parameters", "DNSSEC authenticated", "Certificate match", "Error"}, rows, width)
	}
	if report.NullMX {
		writeReportTable(builder, "Null MX", []string{"Status", "Meaning"}, [][]string{{"published", "domain explicitly declines inbound mail"}}, width)
	}
	if len(report.Reachability) > 0 {
		var rows [][]string
		for _, probe := range report.Reachability {
			result := "pass"
			if !probe.Reachable {
				result = probe.Error
			}
			rows = append(rows, []string{probe.Address, probe.Network, fmt.Sprintf("%s/%d", probe.Method, probe.Port), result, probe.Duration.String()})
		}
		writeReportTable(builder, "Reachability", []string{"Address", "Network", "Probe", "Result", "Time"}, rows, width)
	}
	if len(report.HTTP) > 0 {
		var rows [][]string
		for _, probe := range report.HTTP {
			status := strconv.Itoa(probe.Status)
			if probe.Error != "" {
				status = probe.Error
			}
			rows = append(rows, []string{probe.URL, status, probe.FinalURL, hstsSummary(probe), altSvcSummary(probe), probe.Duration.String()})
		}
		writeReportTable(builder, "HTTP", []string{"URL", "Status", "Final URL", "HSTS", "Alt-Svc", "Time"}, rows, width)
	}
	if len(report.TLS) > 0 {
		writeReportTable(builder, "TLS", []string{"Name", "Verified", "Version", "ALPN", "Issuer", "Subject", "SANs", "OCSP/SCT", "Expires", "Failure"}, tlsReportRows(report.TLS), width)
	}
	if len(report.Mail) > 0 {
		var rows [][]string
		for _, probe := range report.Mail {
			result := "reachable"
			if probe.Error != "" {
				result = probe.Error
			}
			rows = append(rows, []string{strconv.Itoa(int(probe.Preference)), probe.Host, result, strconv.FormatBool(probe.STARTTLS), strings.Join(probe.Capabilities, ", ")})
		}
		writeReportTable(builder, "Mail", []string{"Pref", "MX", "SMTP", "STARTTLS", "Capabilities"}, rows, width)
	}
	if len(report.Services) > 0 {
		var rows [][]string
		for _, probe := range report.Services {
			result := "reachable"
			if probe.Error != "" {
				result = probe.Error
			}
			rows = append(rows, []string{probe.Source, probe.Name, probe.Target, strconv.Itoa(int(probe.Port)), result})
		}
		writeReportTable(builder, "Advertised services", []string{"Source", "Name", "Target", "Port", "Result"}, rows, width)
	}
	if len(report.Path) > 0 {
		var rows [][]string
		for _, hop := range report.Path {
			result := "transit"
			if hop.Reached {
				result = "destination"
			}
			if hop.Error != "" {
				result = hop.Error
			}
			rows = append(rows, []string{strconv.Itoa(hop.Hop), hop.Address, result, hop.Duration.String()})
		}
		writeReportTable(builder, "Network path", []string{"Hop", "Address", "Result", "Time"}, rows, width)
	}
	if len(report.RemoteProbes) > 0 {
		writeReportTable(builder, "Globalping remote probes", []string{"Type", "Location", "Status", "Time", "Result"}, remoteProbeRows(report.RemoteProbes), width)
	}
}

func writeReportTable(builder *strings.Builder, title string, headers []string, rows [][]string, requestedWidth int) {
	if len(rows) == 0 {
		return
	}
	tree := requestedWidth < 0
	if tree {
		requestedWidth = -requestedWidth
		writeReportTreeTable(builder, title, headers, rows, requestedWidth)
		return
	}
	fmt.Fprintf(builder, "\n%s\n", title)
	columns := len(headers)
	widths := make([]int, columns)
	for index, header := range headers {
		widths[index] = runewidth.StringWidth(header)
	}
	for _, row := range rows {
		for index := 0; index < columns && index < len(row); index++ {
			widths[index] = min(max(widths[index], dashboardDisplayWidth(safeText(row[index]))), 48)
		}
	}
	if requestedWidth > 0 {
		available := requestedWidth - (3*columns + 1)
		for totalReportWidth(widths) > available && available >= columns {
			widest := 0
			for index := 1; index < len(widths); index++ {
				if widths[index] > widths[widest] {
					widest = index
				}
			}
			if widths[widest] <= 4 {
				break
			}
			widths[widest]--
		}
	}
	writeBorder := func(left, middle, right string) {
		builder.WriteString(left)
		for index, width := range widths {
			if index > 0 {
				builder.WriteString(middle)
			}
			builder.WriteString(strings.Repeat("─", width+2))
		}
		builder.WriteString(right + "\n")
	}
	writeCells := func(values []string) {
		wrapped := make([][]string, len(widths))
		height := 1
		for index, width := range widths {
			if index < len(values) {
				wrapped[index] = wrapReportCell(safeText(values[index]), width)
			} else {
				wrapped[index] = []string{""}
			}
			height = max(height, len(wrapped[index]))
		}
		for line := 0; line < height; line++ {
			builder.WriteString("│")
			for index, width := range widths {
				value := ""
				if line < len(wrapped[index]) {
					value = wrapped[index][line]
				}
				fmt.Fprintf(builder, " %s%s │", value, strings.Repeat(" ", max(0, width-dashboardDisplayWidth(value))))
			}
			builder.WriteByte('\n')
		}
	}
	writeBorder("┌", "┬", "┐")
	writeCells(headers)
	writeBorder("├", "┼", "┤")
	for _, row := range rows {
		writeCells(row)
	}
	writeBorder("└", "┴", "┘")
}

type reportTreeCell struct {
	label string
	value string
}

func writeReportTreeTable(builder *strings.Builder, title string, headers []string, rows [][]string, width int) {
	fmt.Fprintf(builder, "\n├── %s\n", title)
	for rowIndex, row := range rows {
		cells := reportTreeCells(headers, row)
		if len(cells) == 0 {
			continue
		}
		rowLast := rowIndex == len(rows)-1
		rowPrefix, childPrefix := "│   ├── ", "│   │   "
		if rowLast {
			rowPrefix, childPrefix = "│   └── ", "│       "
		}
		writeReportTreeValue(builder, rowPrefix, reportTreeCellText(cells[0], len(cells) == 1), width)
		for cellIndex := 1; cellIndex < len(cells); cellIndex++ {
			branch := childPrefix + "├── "
			if cellIndex == len(cells)-1 {
				branch = childPrefix + "└── "
			}
			writeReportTreeValue(builder, branch, reportTreeCellText(cells[cellIndex], false), width)
		}
	}
}

func reportTreeCells(headers, row []string) []reportTreeCell {
	count := max(len(headers), len(row))
	cells := make([]reportTreeCell, 0, count)
	for index := 0; index < count; index++ {
		value := ""
		if index < len(row) {
			value = safeText(row[index])
		}
		if value == "" {
			continue
		}
		label := ""
		if index < len(headers) {
			label = headers[index]
		}
		cells = append(cells, reportTreeCell{label: label, value: value})
	}
	return cells
}

func reportTreeCellText(cell reportTreeCell, single bool) string {
	if single || cell.label == "" {
		return cell.value
	}
	return cell.label + ": " + cell.value
}

func writeReportTreeValue(builder *strings.Builder, prefix, value string, width int) {
	contentWidth := max(1, width-dashboardDisplayWidth(prefix))
	chunks := wrapReportCell(safeText(value), contentWidth)
	for index, chunk := range chunks {
		linePrefix := strings.Repeat(" ", dashboardDisplayWidth(prefix))
		if index == 0 {
			linePrefix = prefix
		}
		fmt.Fprintln(builder, linePrefix+chunk)
	}
}

func totalReportWidth(widths []int) int {
	total := 0
	for _, width := range widths {
		total += width
	}
	return total
}

func wrapReportCell(value string, width int) []string {
	if width < 1 || value == "" {
		return []string{""}
	}
	var lines []string
	for _, paragraph := range strings.Split(value, "\n") {
		paragraph = strings.TrimSpace(paragraph)
		for runewidth.StringWidth(paragraph) > width {
			piece := runewidth.Truncate(paragraph, width, "")
			cut := strings.LastIndexAny(piece, " \t/;,|")
			if cut > 0 && runewidth.StringWidth(piece[:cut]) >= width/2 {
				piece = strings.TrimSpace(piece[:cut])
			}
			if piece == "" {
				piece = runewidth.Truncate(paragraph, width, "")
			}
			lines = append(lines, piece)
			paragraph = strings.TrimSpace(strings.TrimPrefix(paragraph, piece))
		}
		lines = append(lines, paragraph)
	}
	if len(lines) == 0 {
		return []string{""}
	}
	return lines
}

func writeMarkdownTable(builder *strings.Builder, heading string, headers []string, rows [][]string) {
	if len(rows) == 0 {
		return
	}
	fmt.Fprintf(builder, "\n### %s\n\n", markdownCell(heading))
	builder.WriteString("| " + strings.Join(headers, " | ") + " |\n")
	builder.WriteString("|")
	for range headers {
		builder.WriteString(" --- |")
	}
	builder.WriteString("\n")
	for _, row := range rows {
		builder.WriteString("|")
		for index := range headers {
			value := ""
			if index < len(row) {
				value = row[index]
			}
			builder.WriteString(" " + markdownCell(value) + " |")
		}
		builder.WriteString("\n")
	}
}

func renderReportMarkdown(report Report) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Whodis %s: `%s`\n\n", report.Operation, markdownCell(report.Subject.Canonical))
	if report.Registration != nil {
		registration := renderMarkdown(report.Registration.AsLookupResult(report.Subject, report.ObservedAt))
		if split := strings.Index(registration, "\n\n"); split >= 0 {
			registration = "## Registration\n\n" + registration[split+2:]
		}
		builder.WriteString(registration)
	}
	if report.Investigation != nil {
		renderInvestigationMarkdown(&builder, report.Investigation)
	}
	findings := uniqueReportFindings(report)
	if len(findings) > 0 {
		builder.WriteString("## Findings\n\n| Result | Check | Summary | Evidence |\n| --- | --- | --- | --- |\n")
		for _, finding := range findings {
			fmt.Fprintf(&builder, "| %s | %s | %s | %s |\n", finding.Severity, markdownCell(finding.Title), markdownCell(finding.Summary), markdownCell(findingEvidenceExcerpt(finding)))
		}
	}
	if report.DNS != nil {
		renderDNSOperationMarkdown(&builder, "DNS", report.DNS)
	}
	if report.Diagnosis != nil {
		renderDiagnosisMarkdown(&builder, report.Diagnosis)
	}
	if len(report.Errors) > 0 {
		builder.WriteString("\n## Partial errors\n\n| Operation | Provider | Kind | Message |\n| --- | --- | --- | --- |\n")
		for _, operationError := range report.Errors {
			fmt.Fprintf(&builder, "| %s | %s | %s | %s |\n", operationError.Operation, markdownCell(operationError.Provider), operationError.Kind, markdownCell(operationError.Message))
		}
	}
	return builder.String()
}

func renderInvestigationMarkdown(builder *strings.Builder, investigation *InvestigationReport) {
	if investigation == nil {
		return
	}
	builder.WriteString("\n## Stack summary\n\n")
	fmt.Fprintf(builder, "%s\n", markdownCell(investigation.Summary))
	writeMarkdownTable(builder, "security.txt", []string{"Aspect", "Observation"}, securityTxtRows(investigation.SecurityTxt))
	if homepage := investigation.Homepage; homepage != nil {
		builder.WriteString("\n### Homepage observations\n\n| Area | Observation |\n| --- | --- |\n")
		for _, row := range homepageObservationRows(homepage) {
			fmt.Fprintf(builder, "| %s | %s |\n", markdownCell(row[0]), markdownCell(row[1]))
		}
	}
	if len(investigation.Components) > 0 {
		builder.WriteString("\n### Detected stack\n\n| Layer | Technology | Role | Confidence | Evidence |\n| --- | --- | --- | --- | --- |\n")
		for _, component := range investigation.Components {
			var evidence []string
			for _, observation := range component.Evidence {
				evidence = append(evidence, strings.TrimSpace(observation.Source+" "+observation.Field+": "+observation.Value))
			}
			if component.EvidenceTotal > len(component.Evidence) {
				evidence = append(evidence, fmt.Sprintf("+%d more evidence signals", component.EvidenceTotal-len(component.Evidence)))
			}
			fmt.Fprintf(builder, "| %s | %s | %s | %s | %s |\n", markdownCell(strings.ReplaceAll(string(component.Category), "_", " ")), markdownCell(technologyDisplay(component)), markdownCell(componentRole(component)), markdownCell(componentConfidence(component)), markdownCell(strings.Join(evidence, "; ")))
		}
	}
	if len(investigation.Networks) > 0 {
		builder.WriteString("\n### Network attribution\n\n| Address | Provider | Registered operator | PTR | CIDR |\n| --- | --- | --- | --- | --- |\n")
		for _, network := range investigation.Networks {
			owner := network.Operator
			if owner == "" {
				owner = network.NetworkName
			}
			fmt.Fprintf(builder, "| %s | %s | %s | %s | %s |\n", markdownCell(network.Address), markdownCell(network.Provider), markdownCell(owner), markdownCell(strings.Join(network.PTR, ", ")), markdownCell(strings.Join(network.CIDR, ", ")))
		}
		writeMarkdownTable(builder, "Network security attribution", []string{"Address", "FCrDNS", "Cloud service/region/prefix", "Origin ASN", "RPKI"}, networkSecurityRows(investigation.Networks))
	}
	if len(investigation.Related) > 0 {
		builder.WriteString("\n### Related domains\n\nPassive observations are historical provider data, not ownership claims. `current` means the hostname still resolves to the observed address.\n\n")
		fmt.Fprintf(builder, "Showing %d of %d observations.\n\n", len(investigation.Related), max(investigation.RelatedTotal, len(investigation.Related)))
		builder.WriteString("| Hostname | Observed IP | Seen | Now | Current DNS | Source |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, related := range investigation.Related {
			fmt.Fprintf(builder, "| %s | %s | %s | %s | %s | %s |\n", markdownCell(related.Hostname), markdownCell(related.Address), markdownCell(formatInvestigationRange(related.FirstSeen, related.LastSeen)), related.Current, markdownCell(strings.Join(related.CurrentValues, ", ")), markdownCell(related.Provider))
		}
	}
	if links := allInvestigationLinks(investigation); len(links) > 0 {
		builder.WriteString("\n### Research links\n\n")
		for _, link := range links {
			fmt.Fprintf(builder, "- [%s](%s) — `%s`\n", markdownCell(link.Label), link.URL, markdownCell(link.Value))
		}
	}
	if len(investigation.Warnings) > 0 {
		builder.WriteString("\n### Investigation notes\n\n")
		for _, warning := range investigation.Warnings {
			fmt.Fprintf(builder, "- %s\n", markdownCell(warning))
		}
	}
}

func homepageObservationRows(homepage *HomepageProfile) [][]string {
	if homepage == nil {
		return nil
	}
	rows := [][]string{{"Response", fmt.Sprintf("%s · %d · %s · %s decoded", homepage.URL, homepage.Status, firstString([]string{homepage.HTTPVersion}, "HTTP"), formatByteCount(homepage.DecodedBytes))}}
	if homepage.MarkupAnalyzed {
		rows = append(rows,
			[]string{"Delivery", homepageSummary(homepage)},
			[]string{"SEO basics", fmt.Sprintf("title %s · description %s · canonical %s · viewport %s · H1 %d · JSON-LD %d", yesNo(homepage.Metadata.Title), yesNo(homepage.Metadata.MetaDescription), yesNo(homepage.Metadata.CanonicalURL != ""), yesNo(homepage.Metadata.Viewport), homepage.Metadata.H1Count, homepage.Metadata.StructuredData)},
		)
	} else {
		rows = append(rows, []string{"Markup", "Not analyzed; only response-header observations are available."})
	}
	rows = append(rows, []string{"Security headers", fmt.Sprintf("HSTS %s · CSP %s · frame protection %s · nosniff %s · referrer policy %s · permissions policy %s", yesNo(homepage.Security.HSTS), yesNo(homepage.Security.CSP), yesNo(homepage.Security.FrameProtection), yesNo(homepage.Security.NoSniff), yesNo(homepage.Security.ReferrerPolicy), yesNo(homepage.Security.PermissionsPolicy))})
	if homepage.MarkupAnalyzed {
		rows = append(rows, []string{"Accessibility markers", fmt.Sprintf("language %s · missing alt %d/%d · unlabeled controls %d/%d", yesNo(homepage.Accessibility.Language), homepage.Accessibility.ImagesMissingAlt, homepage.Assets.Images, homepage.Accessibility.FormControlsMissingLabel, homepage.Accessibility.FormControls)})
	}
	return rows
}

func renderDNSOperationMarkdown(builder *strings.Builder, title string, dns *DNSOperationResult) {
	if dns == nil {
		return
	}
	fmt.Fprintf(builder, "\n## %s\n\n", title)
	if dns.Mode != "" {
		fmt.Fprintf(builder, "Mode: `%s`\n", markdownCell(dns.Mode))
	}
	writeMarkdownTable(builder, "DNSSEC hygiene", []string{"Aspect", "Observation"}, dnssecHygieneRows(dns.DNSSECHygiene))
	writeMarkdownTable(builder, "Delegation health", []string{"Aspect", "Observation"}, delegationHealthRows(dns.DelegationHealth))
	consensusTitle := "Resolver consensus"
	if dns.ConsensusSplit {
		consensusTitle += " — consensus split detected"
	}
	writeMarkdownTable(builder, consensusTitle, []string{"Question", "Answers", "Resolvers", "Selected"}, consensusGroupRows(dns))
	if len(dns.Messages) > 0 {
		builder.WriteString("\n### Queries\n\n| Name | Type | Resolver | Transport | RCODE | DNSSEC | Error |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, message := range dns.Messages {
			fmt.Fprintf(builder, "| %s | %s | %s | %s | %s | %s | %s |\n", markdownCell(message.Name), markdownCell(message.Type), markdownCell(message.Resolver), markdownCell(message.Transport), markdownCell(message.Rcode), markdownCell(message.DNSSEC), markdownCell(message.Error))
		}
	}
	type sectionRecord struct {
		section string
		record  DNSRecord
	}
	var records []sectionRecord
	if dns.Inventory != nil {
		for _, record := range uniqueDNSRecords(dns.Inventory.Records) {
			records = append(records, sectionRecord{"inventory", record})
		}
	}
	if dns.Transfer != nil {
		transferRecords := dns.Transfer.Records
		if !strings.EqualFold(dns.Transfer.Method, "ixfr") {
			transferRecords = uniqueDNSRecords(transferRecords)
		}
		for _, record := range transferRecords {
			records = append(records, sectionRecord{"transfer", record})
		}
	}
	for _, message := range dns.Messages {
		for _, section := range []struct {
			name    string
			records []DNSRecord
		}{{"answer", message.Answer}, {"authority", message.Authority}, {"additional", message.Additional}} {
			for _, record := range uniqueDNSRecords(section.records) {
				records = append(records, sectionRecord{section.name, record})
			}
		}
	}
	if len(records) > 0 {
		builder.WriteString("\n### Records\n\n| Section | Name | Type | TTL | Value |\n| --- | --- | --- | ---: | --- |\n")
		for _, item := range records {
			fmt.Fprintf(builder, "| %s | %s | %s | %d | %s |\n", item.section, markdownCell(item.record.Name), item.record.Type, item.record.TTL, markdownCell(item.record.Value))
		}
	}
	if len(dns.Differences) > 0 {
		builder.WriteString("\n### Resolver differences\n\n| Query | Resolver | Missing | Extra |\n| --- | --- | --- | --- |\n")
		for _, difference := range dns.Differences {
			query := strings.TrimSpace(difference.Name + " " + difference.Type)
			fmt.Fprintf(builder, "| %s | %s | %s | %s |\n", markdownCell(query), markdownCell(difference.Resolver), markdownCell(strings.Join(difference.Missing, "; ")), markdownCell(strings.Join(difference.Extra, "; ")))
		}
	}
	if len(dns.Trace) > 0 {
		builder.WriteString("\n### Delegation trace\n\n| Hop | Zone | Server | RCODE | DNSSEC | Nameservers | Addresses | Error |\n| ---: | --- | --- | --- | --- | --- | --- | --- |\n")
		for index, hop := range dns.Trace {
			fmt.Fprintf(builder, "| %d | %s | %s | %s | %s | %s | %s | %s |\n", index+1, markdownCell(hop.Zone), markdownCell(hop.Server), markdownCell(hop.Rcode), markdownCell(hop.DNSSEC), markdownCell(strings.Join(hop.Nameservers, ", ")), markdownCell(strings.Join(hop.Addresses, ", ")), markdownCell(hop.Error))
		}
	}
	if len(dns.Remote) > 0 {
		builder.WriteString("\n### Globalping DNS\n\n| Location | Resolver | Status | RCODE | Answers | Error |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, measurement := range dns.Remote {
			answers := make([]string, 0, len(measurement.Answers))
			for _, record := range measurement.Answers {
				answers = append(answers, record.Type+" "+record.Value)
			}
			fmt.Fprintf(builder, "| %s | %s | %s | %s | %s | %s |\n", markdownCell(measurement.Location), markdownCell(measurement.Resolver), markdownCell(measurement.Status), markdownCell(measurement.Rcode), markdownCell(strings.Join(answers, "; ")), markdownCell(measurement.Error))
		}
	}
	warnings := append([]string(nil), dns.Warnings...)
	if dns.Inventory != nil {
		warnings = append(warnings, dns.Inventory.Warnings...)
	}
	if dns.Transfer != nil {
		warnings = append(warnings, dns.Transfer.Warnings...)
	}
	if len(warnings) > 0 {
		builder.WriteString("\n### DNS warnings\n\n")
		for _, warning := range uniqueStrings(warnings) {
			fmt.Fprintf(builder, "- %s\n", markdownCell(warning))
		}
	}
}

func renderDiagnosisMarkdown(builder *strings.Builder, diagnosis *DiagnosisReport) {
	if diagnosis == nil {
		return
	}
	builder.WriteString("\n## Diagnosis\n")
	if diagnosis.DNS != nil {
		renderDNSOperationMarkdown(builder, "Diagnostic DNS inventory", diagnosis.DNS)
	}
	if diagnosis.Delegation != nil {
		renderDNSOperationMarkdown(builder, "Diagnostic delegation", diagnosis.Delegation)
	}
	writeMarkdownTable(builder, "SPF analysis", []string{"Aspect", "Observation"}, spfAnalysisRows(diagnosis.SPF))
	writeMarkdownTable(builder, "DMARC policy", []string{"Aspect", "Observation"}, dmarcAnalysisRows(diagnosis.DMARC))
	writeMarkdownTable(builder, "MTA-STS", []string{"Aspect", "Observation"}, mtaStsRows(diagnosis))
	writeMarkdownTable(builder, fmt.Sprintf("DANE TLSA · %d observations", len(diagnosis.TLSA)), []string{"Owner", "Present", "Parameters", "DNSSEC authenticated", "Certificate match", "Error"}, tlsaObservationRows(diagnosis.TLSA))
	if diagnosis.NullMX {
		writeMarkdownTable(builder, "Null MX", []string{"Status", "Meaning"}, [][]string{{"published", "domain explicitly declines inbound mail"}})
	}
	if len(diagnosis.Reachability) > 0 {
		builder.WriteString("\n### Reachability\n\n| Address | Network | Method | Port | Reachable | Error |\n| --- | --- | --- | ---: | --- | --- |\n")
		for _, probe := range diagnosis.Reachability {
			fmt.Fprintf(builder, "| %s | %s | %s | %d | %t | %s |\n", markdownCell(probe.Address), markdownCell(probe.Network), markdownCell(probe.Method), probe.Port, probe.Reachable, markdownCell(probe.Error))
		}
	}
	if len(diagnosis.HTTP) > 0 {
		builder.WriteString("\n### HTTP\n\n| URL | Status | Final URL | Healthy | HSTS | Alt-Svc | Redirects | Error |\n| --- | ---: | --- | --- | --- | --- | --- | --- |\n")
		for _, probe := range diagnosis.HTTP {
			fmt.Fprintf(builder, "| %s | %d | %s | %t | %s | %s | %s | %s |\n", markdownCell(probe.URL), probe.Status, markdownCell(probe.FinalURL), probe.Healthy, markdownCell(hstsSummary(probe)), markdownCell(altSvcSummary(probe)), markdownCell(strings.Join(probe.Redirects, " → ")), markdownCell(probe.Error))
		}
	}
	if len(diagnosis.TLS) > 0 {
		builder.WriteString("\n### TLS\n\n| Server | Address | Version | Issuer | Subject | SANs | OCSP/SCT | Certificate expires | Verified | Error |\n| --- | --- | --- | --- | --- | ---: | --- | --- | --- | --- |\n")
		for _, probe := range diagnosis.TLS {
			fmt.Fprintf(builder, "| %s | %s | %s | %s | %s | %d | %s | %s | %t | %s |\n", markdownCell(probe.ServerName), markdownCell(probe.Address), markdownCell(probe.Version), markdownCell(probe.Issuer), markdownCell(probe.Subject), len(probe.DNSNames), markdownCell(fmt.Sprintf("OCSP %s · SCT %d", yesNo(probe.OCSPStapled), probe.SCTCount)), markdownCell(formatReportTime(probe.NotAfter)), probe.Verified, markdownCell(probe.Error))
		}
	}
	if len(diagnosis.Mail) > 0 {
		builder.WriteString("\n### Mail\n\n| MX | Preference | Address | Reachable | STARTTLS | TLS verified | Capabilities | Error |\n| --- | ---: | --- | --- | --- | --- | --- | --- |\n")
		for _, probe := range diagnosis.Mail {
			fmt.Fprintf(builder, "| %s | %d | %s | %t | %t | %t | %s | %s |\n", markdownCell(probe.Host), probe.Preference, markdownCell(probe.Address), probe.Reachable, probe.STARTTLS, probe.TLSVerified, markdownCell(strings.Join(probe.Capabilities, ", ")), markdownCell(probe.Error))
		}
	}
	if len(diagnosis.Services) > 0 {
		builder.WriteString("\n### Advertised services\n\n| Source | Name | Target | Port | Reachable | Error |\n| --- | --- | --- | ---: | --- | --- |\n")
		for _, probe := range diagnosis.Services {
			fmt.Fprintf(builder, "| %s | %s | %s | %d | %t | %s |\n", markdownCell(probe.Source), markdownCell(probe.Name), markdownCell(probe.Target), probe.Port, probe.Reachable, markdownCell(probe.Error))
		}
	}
	if len(diagnosis.Path) > 0 {
		builder.WriteString("\n### Network path\n\n| Hop | Address | Reached | Error |\n| ---: | --- | --- | --- |\n")
		for _, hop := range diagnosis.Path {
			fmt.Fprintf(builder, "| %d | %s | %t | %s |\n", hop.Hop, markdownCell(hop.Address), hop.Reached, markdownCell(hop.Error))
		}
	}
	if len(diagnosis.Policies) > 0 {
		builder.WriteString("\n### Mail policies\n\n| Policy | Values |\n| --- | --- |\n")
		keys := make([]string, 0, len(diagnosis.Policies))
		for key := range diagnosis.Policies {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			fmt.Fprintf(builder, "| %s | %s |\n", markdownCell(key), markdownCell(strings.Join(diagnosis.Policies[key], "; ")))
		}
	}
	if len(diagnosis.RemoteProbes) > 0 {
		writeMarkdownTable(builder, "Globalping remote probes", []string{"Type", "Location", "Status", "Time", "Result"}, remoteProbeRows(diagnosis.RemoteProbes))
	}
	if len(diagnosis.Warnings) > 0 {
		builder.WriteString("\n### Diagnosis warnings\n\n")
		for _, warning := range uniqueStrings(diagnosis.Warnings) {
			fmt.Fprintf(builder, "- %s\n", markdownCell(warning))
		}
	}
}

func formatReportTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format("2006-01-02")
}
