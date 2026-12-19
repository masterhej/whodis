package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Alex9001/whodis/v2"
)

const maximumSavedReportInput = 64 << 20

type pivotCommandOptions struct {
	kinds    []string
	input    string
	inputSet bool
	json     bool
	targets  []string
	help     bool
}

type explainCommandOptions struct {
	findingID string
	input     string
	inputSet  bool
	json      bool
	help      bool
}

type findingExplanation struct {
	ID           string            `json:"id" yaml:"id"`
	Severity     whodis.Severity   `json:"severity" yaml:"severity"`
	Title        string            `json:"title" yaml:"title"`
	Summary      string            `json:"summary" yaml:"summary"`
	Subject      string            `json:"subject,omitempty" yaml:"subject,omitempty"`
	Evidence     map[string]string `json:"evidence,omitempty" yaml:"evidence,omitempty"`
	EvidenceRefs []string          `json:"evidence_refs,omitempty" yaml:"evidence_refs,omitempty"`
}

func runPivotCommand(args []string, stdout, stderr io.Writer, runtime cliRuntime) int {
	options, err := parsePivotCommandArgs(args)
	if err != nil {
		fmt.Fprintln(stderr, "whodis:", err)
		printPivotUsage(stderr)
		return 2
	}
	if options.help {
		printPivotUsage(stdout)
		return 0
	}
	var reports []whodis.Report
	if options.inputSet || len(options.targets) == 0 {
		reports, err = readSavedReports(options.input, runtime)
	} else {
		var code int
		reports, code = runLivePivotReports(options, stderr, runtime)
		if code != 0 {
			return code
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "whodis:", err)
		return 1
	}
	items := whodis.ExtractPivots(reports, options.kinds)
	if options.json {
		if items == nil {
			items = []whodis.PivotItem{}
		}
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(items); err != nil {
			fmt.Fprintln(stderr, "whodis: could not render pivots:", err)
			return 1
		}
		return 0
	}
	for _, item := range items {
		fmt.Fprintln(stdout, item.Value)
	}
	return 0
}

func parsePivotCommandArgs(args []string) (pivotCommandOptions, error) {
	var options pivotCommandOptions
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if arg == "--" {
			options.targets = append(options.targets, args[index+1:]...)
			break
		}
		name, inline, hasInline := strings.Cut(arg, "=")
		value := func() (string, error) {
			if hasInline {
				return inline, nil
			}
			if index+1 >= len(args) {
				return "", fmt.Errorf("%s requires a value", name)
			}
			index++
			return args[index], nil
		}
		switch name {
		case "-h", "--help":
			options.help = true
		case "--to":
			v, err := value()
			if err != nil {
				return options, err
			}
			options.kinds = append(options.kinds, splitCommaValues(v)...)
		case "-i", "--input":
			v, err := value()
			if err != nil {
				return options, err
			}
			if strings.TrimSpace(v) == "" {
				return options, fmt.Errorf("%s requires a non-empty path", name)
			}
			options.input, options.inputSet = v, true
		case "--json":
			if hasInline {
				return options, fmt.Errorf("--json does not take a value")
			}
			options.json = true
		default:
			if strings.HasPrefix(arg, "-") {
				return options, fmt.Errorf("unknown option %s", arg)
			}
			options.targets = append(options.targets, arg)
		}
	}
	if options.help {
		return options, nil
	}
	if len(options.kinds) == 0 {
		return options, fmt.Errorf("pivot requires --to ip,ns,mx,asn,handle,san,cname,ptr,related, or all")
	}
	if options.inputSet && len(options.targets) > 0 {
		return options, fmt.Errorf("pivot input files cannot be combined with live targets")
	}
	for _, kind := range options.kinds {
		if !validPivotKind(kind) {
			return options, fmt.Errorf("unknown pivot kind %q", kind)
		}
	}
	return options, nil
}

func validPivotKind(kind string) bool {
	for _, supported := range []string{"ip", "ns", "mx", "asn", "handle", "san", "cname", "ptr", "related", "all"} {
		if kind == supported {
			return true
		}
	}
	return false
}

func pivotLiveOperation(kinds []string) whodis.Operation {
	for _, value := range kinds {
		for _, kind := range strings.Split(value, ",") {
			switch strings.ToLower(strings.TrimSpace(kind)) {
			case "all", "asn", "san", "related":
				return whodis.OperationInvestigate
			}
		}
	}
	return whodis.OperationInspect
}

func runLivePivotReports(options pivotCommandOptions, stderr io.Writer, runtime cliRuntime) ([]whodis.Report, int) {
	if len(options.targets) == 0 {
		fmt.Fprintln(stderr, "whodis: pivot requires a saved report input or at least one live target")
		return nil, 2
	}
	operation := pivotLiveOperation(options.kinds)
	for _, target := range options.targets {
		if _, err := whodis.ParseSubject(target, operation); err != nil {
			fmt.Fprintln(stderr, "whodis:", err)
			return nil, 2
		}
	}
	timeout := 15 * time.Second
	if operation == whodis.OperationInvestigate {
		timeout = 30 * time.Second
	}
	engine := runtime.engineFor(whodis.EngineOptions{Timeout: timeout})
	defer engine.Close()
	ctx, stop := runtime.commandContext()
	defer stop()
	requests := make([]whodis.Request, len(options.targets))
	for index, target := range options.targets {
		requests[index] = whodis.Request{Operation: operation, Target: target, Timeout: timeout}
	}
	batch, err := engine.RunBatch(ctx, whodis.BatchRequest{Requests: requests, Workers: min(4, len(requests))})
	if err != nil {
		printLookupError(stderr, err, whodis.FormatPlain)
		return nil, exitCode(err)
	}
	if code := reportLivePivotErrors(batch.Reports, stderr); code != 0 {
		return nil, code
	}
	return batch.Reports, 0
}

func reportLivePivotErrors(reports []whodis.Report, stderr io.Writer) int {
	failures := 0
	var singleErrorKind whodis.ErrorKind
	for index := range reports {
		report := &reports[index]
		if len(report.Errors) == 0 {
			continue
		}
		failures++
		if len(reports) == 1 && singleErrorKind == "" {
			singleErrorKind = report.Errors[0].Kind
		}
		target := report.Subject.Canonical
		if target == "" {
			target = report.Subject.Original
		}
		if target == "" {
			target = "target"
		}
		for _, operationError := range report.Errors {
			fmt.Fprintf(stderr, "whodis: %s: %s: %s\n", target, operationError.Kind, operationError.Message)
		}
	}
	if failures == 0 {
		return 0
	}
	return reportFailureSummary(stderr, len(reports), failures, singleErrorKind)
}

func readSavedReports(path string, runtime cliRuntime) ([]whodis.Report, error) {
	var reader io.Reader
	description := "standard input"
	if path != "" && path != "-" {
		file, err := os.Open(path) // #nosec G304 -- path is an explicit user-supplied report input.
		if err != nil {
			return nil, fmt.Errorf("could not open report input %s: %w", path, err)
		}
		defer file.Close()
		reader = file
		description = path
	} else {
		if runtime.stdin == nil {
			return nil, fmt.Errorf("standard input is unavailable")
		}
		if path == "" && runtime.stdinIsTerminal != nil && runtime.stdinIsTerminal() {
			return nil, fmt.Errorf("report input is required; use -i <report.json|-> or pipe a report")
		}
		reader = runtime.stdin
	}
	payload, err := io.ReadAll(io.LimitReader(reader, maximumSavedReportInput+1))
	if err != nil {
		return nil, fmt.Errorf("could not read %s: %w", description, err)
	}
	if len(payload) > maximumSavedReportInput {
		return nil, fmt.Errorf("%s exceeds the %d MiB report-input limit", description, maximumSavedReportInput/(1<<20))
	}
	reports, err := decodeSavedReports(payload)
	if err != nil {
		return nil, fmt.Errorf("could not parse %s: %w", description, err)
	}
	return reports, nil
}

func decodeSavedReports(payload []byte) ([]whodis.Report, error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return nil, errors.New("empty report input")
	}
	if reports, ok := decodeSingleSavedJSON(trimmed); ok {
		return reports, nil
	}
	scanner := bufio.NewScanner(bytes.NewReader(trimmed))
	scanner.Buffer(make([]byte, 64<<10), maximumSavedReportInput)
	var reports []whodis.Report
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var report whodis.Report
		if err := json.Unmarshal(line, &report); err != nil {
			return nil, fmt.Errorf("invalid NDJSON report on line %d: %w", lineNumber, err)
		}
		if report.Operation == "" && report.Subject.Canonical == "" {
			return nil, fmt.Errorf("line %d is not a whodis report", lineNumber)
		}
		reports = append(reports, report)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(reports) == 0 {
		return nil, errors.New("input is neither a report, batch report, nor NDJSON reports")
	}
	return reports, nil
}

func decodeSingleSavedJSON(payload []byte) ([]whodis.Report, bool) {
	var envelope struct {
		Reports   json.RawMessage  `json:"reports"`
		Operation whodis.Operation `json:"operation"`
	}
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return nil, false
	}
	if len(envelope.Reports) > 0 && string(envelope.Reports) != "null" {
		var batch whodis.BatchReport
		if err := json.Unmarshal(payload, &batch); err == nil {
			return batch.Reports, true
		}
	}
	if envelope.Operation == "" {
		return nil, false
	}
	var report whodis.Report
	if err := json.Unmarshal(payload, &report); err != nil {
		return nil, false
	}
	return []whodis.Report{report}, true
}

func runExplainCommand(args []string, stdout, stderr io.Writer, runtime cliRuntime) int {
	options, err := parseExplainCommandArgs(args)
	if err != nil {
		fmt.Fprintln(stderr, "whodis:", err)
		printExplainUsage(stderr)
		return 2
	}
	if options.help {
		printExplainUsage(stdout)
		return 0
	}
	reports, err := readSavedReports(options.input, runtime)
	if err != nil {
		fmt.Fprintln(stderr, "whodis:", err)
		return 1
	}
	matches := collectFindingExplanations(reports, options.findingID)
	return writeFindingExplanations(stdout, stderr, matches, options.json)
}

func parseExplainCommandArgs(args []string) (explainCommandOptions, error) {
	var options explainCommandOptions
	for index := 0; index < len(args); index++ {
		arg := args[index]
		name, inline, hasInline := strings.Cut(arg, "=")
		value := func() (string, error) {
			if hasInline {
				return inline, nil
			}
			if index+1 >= len(args) {
				return "", fmt.Errorf("%s requires a value", name)
			}
			index++
			return args[index], nil
		}
		switch name {
		case "-h", "--help":
			options.help = true
		case "-i", "--input":
			v, err := value()
			if err != nil {
				return options, err
			}
			if strings.TrimSpace(v) == "" {
				return options, fmt.Errorf("%s requires a non-empty path", name)
			}
			options.input, options.inputSet = v, true
		case "--json":
			if hasInline {
				return options, fmt.Errorf("--json does not take a value")
			}
			options.json = true
		default:
			if strings.HasPrefix(arg, "-") {
				return options, fmt.Errorf("unknown option %s", arg)
			}
			if options.findingID != "" {
				return options, fmt.Errorf("explain accepts exactly one finding ID")
			}
			options.findingID = arg
		}
	}
	if options.help {
		return options, nil
	}
	if strings.TrimSpace(options.findingID) == "" {
		return options, fmt.Errorf("explain requires a finding ID")
	}
	return options, nil
}

func collectFindingExplanations(reports []whodis.Report, findingID string) []findingExplanation {
	var matches []findingExplanation
	for index := range reports {
		findings := append([]whodis.Finding(nil), reports[index].Findings...)
		if reports[index].Diagnosis != nil {
			findings = append(findings, reports[index].Diagnosis.Findings...)
		}
		if reports[index].Investigation != nil {
			findings = append(findings, reports[index].Investigation.Findings...)
		}
		for _, finding := range findings {
			if finding.ID == findingID {
				matches = append(matches, explanationFromFinding(finding))
			}
		}
	}
	return matches
}

func explanationFromFinding(finding whodis.Finding) findingExplanation {
	return findingExplanation{
		ID: finding.ID, Severity: finding.Severity, Title: finding.Title, Summary: finding.Summary,
		Subject: finding.Subject, Evidence: copyStringMap(finding.Evidence), EvidenceRefs: append([]string(nil), finding.EvidenceRefs...),
	}
}

func copyStringMap(values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	copied := make(map[string]string, len(values))
	for key, value := range values {
		copied[key] = value
	}
	return copied
}

func writeFindingExplanations(stdout, stderr io.Writer, matches []findingExplanation, asJSON bool) int {
	if len(matches) == 0 {
		fmt.Fprintln(stderr, "whodis: finding ID was not found")
		return 3
	}
	if asJSON {
		var value any = matches
		if len(matches) == 1 {
			value = matches[0]
		}
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(value); err != nil {
			fmt.Fprintln(stderr, "whodis: could not render finding explanation:", err)
			return 1
		}
		return 0
	}
	for index, match := range matches {
		if index > 0 {
			fmt.Fprintln(stdout)
		}
		writeFindingExplanationText(stdout, match)
	}
	return 0
}

func writeFindingExplanationText(stdout io.Writer, match findingExplanation) {
	fmt.Fprintln(stdout, "ID:", match.ID)
	fmt.Fprintln(stdout, "Severity:", match.Severity)
	fmt.Fprintln(stdout, "Title:", match.Title)
	fmt.Fprintln(stdout, "Summary:", match.Summary)
	if match.Subject != "" {
		fmt.Fprintln(stdout, "Subject:", match.Subject)
	}
	if len(match.Evidence) > 0 {
		fmt.Fprintln(stdout, "Evidence:")
		keys := make([]string, 0, len(match.Evidence))
		for key := range match.Evidence {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			fmt.Fprintf(stdout, "  %s: %s\n", key, match.Evidence[key])
		}
	}
	if len(match.EvidenceRefs) > 0 {
		fmt.Fprintln(stdout, "Evidence references:")
		for _, reference := range match.EvidenceRefs {
			fmt.Fprintln(stdout, "  -", reference)
		}
	}
}

func printPivotUsage(writer io.Writer) {
	fmt.Fprint(writer, `Usage:
  whodis pivot --to <kinds> [-i <report.json|->] [--json]
  whodis pivot --to <kinds> <target...> [--json]

Kinds: ip, ns, mx, asn, handle, san, cname, ptr, related, or all.
With -i or piped input, pivot reads a Report, BatchReport, or NDJSON reports.
With positional targets it runs inspect for DNS/registration pivots and investigate
when ASN, SAN, related, or all pivots are requested. Plain output is one canonical
pivot target per line, ready for Unix pipelines.

Examples:
  whodis pivot --to ns,mx example.com
  whodis investigate example.com --ndjson | whodis pivot --to ip,related -i -
  whodis pivot --to all -i report.json --json
`)
}

func printExplainUsage(writer io.Writer) {
	fmt.Fprint(writer, `Usage: whodis explain <finding-id> [-i <report.json|->] [--json]

Prints a finding's severity, title, summary, subject, evidence key/value pairs,
and evidence references from a saved Report, BatchReport, or NDJSON stream.
Exit code 3 means the requested finding ID is absent.

Example: whodis explain tls.expiry -i report.json
`)
}
