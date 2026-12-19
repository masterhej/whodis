package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/Alex9001/whodis/v2"
	"github.com/Alex9001/whodis/v2/internal/helpdocs"

	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

var version = "dev"

type cliTask string

const (
	taskLookup       cliTask = "lookup"
	taskScan         cliTask = "scan"
	taskAXFR         cliTask = "axfr"
	taskExpires      cliTask = "expires"
	taskGet          cliTask = "get"
	taskDNSQuery     cliTask = "dns-query"
	taskDNSInventory cliTask = "dns-inventory"
	taskDNSCompare   cliTask = "dns-compare"
	taskDNSTrace     cliTask = "dns-trace"
	taskDNSTransfer  cliTask = "dns-transfer"
	taskDiagnose     cliTask = "diagnose"
	taskInvestigate  cliTask = "investigate"
)

type cliOptions struct {
	target            string // retained for single-target compatibility in callers/tests
	targets           []string
	inputSources      []cliInputSource
	fields            []whodis.ProjectionField
	fieldPaths        []string
	jobs              int
	format            string
	formatSet         bool
	output            string
	resume            string
	task              cliTask
	protocol          whodis.Protocol
	protocolSet       bool
	fallback          whodis.FallbackMode
	fallbackSet       bool
	server            string
	timeout           time.Duration
	timeoutSet        bool
	refreshBootstrap  bool
	dnsResolver       string
	dnsResolvers      []string
	recordTypes       []string
	dnsClass          string
	resolverStrategy  whodis.ResolverStrategy
	edns              whodis.EDNSOptions
	dnssecSet         bool
	transfer          whodis.TransferOptions
	tsigSecretEnv     string
	tsigSecretFile    string
	allowPrivate      bool
	allowInsecureHTTP bool
	noRecursion       bool
	checkingDisabled  bool
	globalping        bool
	globalpingFrom    []string
	globalpingLimit   int
	trace             bool
	remote            bool
	enrichments       []string
	relatedLimit      int
	linkProviders     []string
	linkProvidersSet  bool
	investigationLink string
	otxEndpoint       string
	rpkiEndpoint      string
	ctEndpoint        string
	cloudRanges       bool
	cloudRangesSet    bool
	cloudRangeStore   *whodis.CloudRangeStore
	cloudEndpoints    map[string]string
	schemaVersion     int
	whyFinding        string
	bundlePath        string
	redact            bool
	color             string
	colorSet          bool
	details           bool
	detailsSet        bool
	force             bool
	saveSnapshot      bool
	snapshotLabel     string
	help              bool
	showVersion       bool
}

type cliInputSource struct {
	target string
	path   string
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	return runWithRuntime(args, stdout, stderr, defaultCLIRuntime())
}

func runWithRuntime(args []string, stdout, stderr io.Writer, runtime cliRuntime) int {
	if code, handled := runAuditCommand(args, stdout, stderr, runtime); handled {
		return code
	}
	if len(args) > 0 && args[0] == "pivot" {
		return runPivotCommand(args[1:], stdout, stderr, runtime)
	}
	if len(args) > 0 && args[0] == "data" {
		return runDataCommand(args[1:], stdout, stderr, runtime)
	}
	if len(args) > 0 && args[0] == "explain" {
		return runExplainCommand(args[1:], stdout, stderr, runtime)
	}
	if len(args) > 0 && args[0] == "config" {
		return runConfig(args[1:], stdout, stderr, runtime)
	}
	if len(args) > 0 && args[0] == "help" {
		return runHelp(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "completion" {
		return runCompletion(args[1:], stdout, stderr)
	}
	options, err := parseArgs(args)
	if err != nil {
		fmt.Fprintln(stderr, "whodis:", err)
		printUsage(stderr)
		return 2
	}
	if options.help {
		if options.task != taskLookup {
			printTaskUsage(stdout, options.task)
		} else if options.protocolSet {
			printProtocolsUsage(stdout)
		} else {
			printUsage(stdout)
		}
		return 0
	}
	if options.showVersion {
		fmt.Fprintln(stdout, "whodis", resolvedVersion())
		return 0
	}
	inputs, err := resolveInputs(options, runtime)
	if err != nil {
		fmt.Fprintln(stderr, "whodis:", err)
		if len(options.inputSources) == 0 {
			printUsage(stderr)
			return 2
		}
		return 1
	}
	if len(inputs) == 0 {
		fmt.Fprintln(stderr, "whodis: a target is required")
		printUsage(stderr)
		return 2
	}
	if err := validateTaskTargets(inputs, options.task); err != nil {
		fmt.Fprintln(stderr, "whodis:", err)
		printTaskUsage(stderr, options.task)
		return 2
	}
	if options.colorSet {
		color, err := parsePersistentColor(options.color)
		if err != nil {
			fmt.Fprintln(stderr, "whodis: --color must be auto, always, or never")
			return 2
		}
		options.color = color
	}
	format, err := chooseFormat(options, stdout, runtime)
	if err != nil {
		fmt.Fprintln(stderr, "whodis:", err)
		var configError *savedConfigError
		if errors.As(err, &configError) {
			return 1
		}
		return 2
	}
	if options.resume != "" && format != whodis.FormatNDJSON {
		fmt.Fprintln(stderr, "whodis: --resume requires ndjson format")
		return 2
	}
	if format == whodis.FormatRaw && options.redact {
		fmt.Fprintln(stderr, "whodis: --redact cannot be combined with raw output")
		return 2
	}
	if format == whodis.FormatRaw && (options.task != taskLookup || len(inputs) != 1 || len(options.fields) > 0 || len(options.fieldPaths) > 0) {
		fmt.Fprintln(stderr, "whodis: raw output requires one ordinary registration lookup")
		return 2
	}
	color, details, err := choosePresentation(options, format, runtime)
	if err != nil {
		fmt.Fprintln(stderr, "whodis:", err)
		var configError *savedConfigError
		if errors.As(err, &configError) {
			return 1
		}
		return 2
	}
	return runEngineTask(inputs, options, format, color, details, stdout, stderr, runtime)
}

func runEngineTask(inputs []string, options cliOptions, format whodis.Format, color string, details bool, stdout, stderr io.Writer, runtime cliRuntime) int {
	operation := taskOperation(options.task)
	if code, ok := loadTaskSecretsAndConfig(&options, stderr, runtime); !ok {
		return code
	}
	if options.cloudRanges && operation == whodis.OperationInvestigate {
		store, _, err := newCloudRangeStoreForCLI(runtime)
		if err != nil {
			fmt.Fprintln(stderr, "whodis:", err)
			return 1
		}
		options.cloudRangeStore = store
		options.cloudEndpoints = cloudEndpointOverrides(runtime)
	}
	dnsOptions := buildEngineDNSOptions(options, runtime)
	registration := whodis.LookupOptions{
		Protocol: options.protocol, Fallback: options.fallback, Server: options.server,
		Timeout: options.timeout, RefreshBootstrap: options.refreshBootstrap,
	}
	otxToken := runtimeGetenv(runtime, "WHODIS_OTX_API_KEY")
	ctx, stopSignals := runtime.commandContext()
	defer stopSignals()

	engine := runtime.engineFor(whodis.EngineOptions{
		Timeout:       options.timeout,
		NetworkPolicy: whodis.NetworkPolicy{AllowPrivate: options.allowPrivate, AllowInsecureHTTP: options.allowInsecureHTTP},
	})
	defer engine.Close()

	if shouldStreamExecution(format, options) {
		return runStreamingTask(ctx, engine, inputs, operation, options, registration, dnsOptions, otxToken, format, stdout, stderr, runtime)
	}
	return runBatchTask(ctx, engine, inputs, operation, options, registration, dnsOptions, otxToken, format, color, details, stdout, stderr, runtime)
}

func taskOperation(task cliTask) whodis.Operation {
	switch task {
	case taskScan:
		return whodis.OperationInspect
	case taskAXFR, taskDNSTransfer:
		return whodis.OperationDNSTransfer
	case taskDNSQuery:
		return whodis.OperationDNSQuery
	case taskDNSInventory:
		return whodis.OperationDNSInventory
	case taskDNSCompare:
		return whodis.OperationDNSCompare
	case taskDNSTrace:
		return whodis.OperationDNSTrace
	case taskDiagnose:
		return whodis.OperationDiagnose
	case taskInvestigate:
		return whodis.OperationInvestigate
	default:
		return whodis.OperationRegistration
	}
}

func runtimeGetenv(runtime cliRuntime, key string) string {
	if runtime.getenv == nil {
		return ""
	}
	return runtime.getenv(key)
}

func loadTaskSecretsAndConfig(options *cliOptions, stderr io.Writer, runtime cliRuntime) (int, bool) {
	if options.tsigSecretEnv != "" {
		options.transfer.TSIGSecret = strings.TrimSpace(runtimeGetenv(runtime, options.tsigSecretEnv))
		if options.transfer.TSIGSecret == "" {
			fmt.Fprintf(stderr, "whodis: environment variable %s is empty\n", options.tsigSecretEnv)
			return 2, false
		}
	}
	if options.tsigSecretFile != "" {
		payload, err := os.ReadFile(options.tsigSecretFile) // #nosec G703 -- explicit user-supplied TSIG secret file path.
		if err != nil {
			fmt.Fprintf(stderr, "whodis: could not read TSIG secret file: %v\n", err)
			return 2, false
		}
		options.transfer.TSIGSecret = strings.TrimSpace(string(payload))
		if options.transfer.TSIGSecret == "" {
			fmt.Fprintln(stderr, "whodis: TSIG secret file is empty")
			return 2, false
		}
	}
	config, exists, err := loadOptionalUserConfig(runtime)
	if err != nil {
		fmt.Fprintln(stderr, "whodis:", err)
		return 1, false
	}
	if exists {
		applyUserConfigDefaults(options, config)
	}
	return 0, true
}

func applyUserConfigDefaults(options *cliOptions, config userConfig) {
	if len(options.dnsResolvers) == 0 {
		options.dnsResolvers = append([]string(nil), config.DNSResolvers...)
	}
	if options.resolverStrategy == "" && config.ResolverStrategy != "" {
		options.resolverStrategy = whodis.ResolverStrategy(config.ResolverStrategy)
	}
	if !options.dnssecSet && config.DNSSEC != nil {
		options.edns.DNSSEC = *config.DNSSEC
	}
	if options.relatedLimit == 0 {
		options.relatedLimit = config.RelatedLimit
	}
	if !options.linkProvidersSet {
		options.linkProviders = append([]string(nil), config.ResearchLinks...)
	}
	if options.investigationLink == "" {
		options.investigationLink = config.InvestigationLink
	}
	if options.otxEndpoint == "" {
		options.otxEndpoint = config.OTXEndpoint
	}
	if !options.cloudRangesSet && config.CloudRanges {
		options.cloudRanges = true
	}
}

func buildEngineDNSOptions(options cliOptions, runtime cliRuntime) whodis.DNSOptions {
	recursive := !options.noRecursion
	dnsOptions := whodis.DNSOptions{
		Types: options.recordTypes, Class: options.dnsClass,
		Resolvers: options.dnsResolvers, Strategy: options.resolverStrategy,
		Recursive: &recursive, CheckingDisabled: options.checkingDisabled,
		EDNS: options.edns, Transfer: options.transfer, Globalping: options.globalping,
		GlobalpingLocations: options.globalpingFrom, GlobalpingLimit: options.globalpingLimit,
		GlobalpingToken: runtimeGetenv(runtime, "GLOBALPING_TOKEN"),
	}
	if options.task == taskDNSTrace && len(dnsOptions.Types) == 0 {
		dnsOptions.Types = []string{"A"}
	}
	return dnsOptions
}

func buildEngineRequest(input string, operation whodis.Operation, options cliOptions, registration whodis.LookupOptions, dnsOptions whodis.DNSOptions, otxToken string) whodis.Request {
	request := whodis.Request{
		Operation: operation, Target: input, Timeout: options.timeout,
		Registration: registration, DNS: dnsOptions,
		Diagnose: whodis.DiagnoseOptions{DNS: dnsOptions, Timeout: options.timeout, Trace: options.trace, Remote: options.remote},
	}
	if operation == whodis.OperationInvestigate {
		request.Investigation = whodis.InvestigationOptions{
			DNS: dnsOptions, Enrichments: append([]string(nil), options.enrichments...),
			RelatedLimit: options.relatedLimit, LinkProviders: append([]string(nil), options.linkProviders...),
			ExternalLinkTemplate: options.investigationLink,
			OTXEndpoint:          options.otxEndpoint, OTXToken: otxToken,
			RPKIEndpoint: options.rpkiEndpoint, CTEndpoint: options.ctEndpoint,
			CloudRanges: options.cloudRanges, CloudRangesAutoRefresh: options.cloudRanges,
			CloudRangeStore: options.cloudRangeStore, CloudRangeEndpoints: options.cloudEndpoints,
		}
	}
	return request
}

func shouldStreamExecution(format whodis.Format, options cliOptions) bool {
	return (format == whodis.FormatNDJSON || format == whodis.FormatCSV) && !options.saveSnapshot && len(options.fields) == 0 && len(options.fieldPaths) == 0 && options.whyFinding == "" && options.bundlePath == ""
}

func runBatchTask(ctx context.Context, engine *whodis.Engine, inputs []string, operation whodis.Operation, options cliOptions, registration whodis.LookupOptions, dnsOptions whodis.DNSOptions, otxToken string, format whodis.Format, color string, details bool, stdout, stderr io.Writer, runtime cliRuntime) int {
	requests := make([]whodis.Request, 0, len(inputs))
	for _, input := range inputs {
		requests = append(requests, buildEngineRequest(input, operation, options, registration, dnsOptions, otxToken))
	}
	progress := newCLIProgressReporter(stderr, runtime, len(inputs) > 1)
	batch, err := engine.RunBatch(ctx, whodis.BatchRequest{
		Requests: requests,
		Workers:  options.jobs,
		OnProgress: func(event whodis.ProgressEvent) {
			progress.Update(event.Completed, event.Total, event.Target)
		},
	})
	progress.Finish()
	if err != nil {
		printLookupError(stderr, err, format)
		return exitCode(err)
	}
	if ctx.Err() != nil {
		printLookupError(stderr, ctx.Err(), format)
		return 1
	}
	batch = applyCLIOutputTransforms(batch, options)
	writer, closeWriter, err := openOutput(options.output, options.force, stdout)
	if err != nil {
		fmt.Fprintln(stderr, "whodis:", err)
		return 1
	}
	renderErr := renderCLIOutput(writer, inputs, batch, options, format, color, details, stderr)
	if renderErr != nil {
		abortOutput(writer)
		if errors.Is(renderErr, errFindingNotFound) {
			return 3
		}
		fmt.Fprintln(stderr, "whodis: could not render output:", renderErr)
		return 1
	}
	if err := closeWriter(); err != nil {
		fmt.Fprintln(stderr, "whodis: could not finalize output:", err)
		return 1
	}
	if options.bundlePath != "" {
		if _, bundleErr := whodis.WriteEvidenceBundle(options.bundlePath, batch, whodis.BundleOptions{Redact: options.redact, Force: options.force}); bundleErr != nil {
			fmt.Fprintln(stderr, "whodis: could not write evidence bundle:", bundleErr)
			return 1
		}
	}
	if options.saveSnapshot {
		if id, saveErr := saveBatchSnapshot(requests, batch, options.snapshotLabel); saveErr != nil {
			fmt.Fprintln(stderr, "whodis: could not save snapshot:", saveErr)
			return 1
		} else {
			fmt.Fprintln(stderr, "whodis: saved snapshot", id)
		}
	}
	failures := 0
	var singleErrorKind whodis.ErrorKind
	for _, report := range batch.Reports {
		if len(report.Errors) > 0 {
			failures++
			if len(batch.Reports) == 1 && singleErrorKind == "" {
				singleErrorKind = report.Errors[0].Kind
			}
		}
	}
	return reportFailureSummary(stderr, len(batch.Reports), failures, singleErrorKind)
}

func applyCLIOutputTransforms(batch whodis.BatchReport, options cliOptions) whodis.BatchReport {
	batch = applyCLISchemaVersion(batch, options.schemaVersion)
	if options.redact {
		batch = whodis.RedactBatchReport(batch)
	}
	return batch
}

func applyCLISchemaVersion(batch whodis.BatchReport, schema int) whodis.BatchReport {
	if schema != 5 && schema != 6 {
		return batch
	}
	batch.SchemaVersion = schema
	for index := range batch.Reports {
		batch.Reports[index].SchemaVersion = schema
	}
	return batch
}

func renderCLIOutput(writer io.Writer, inputs []string, batch whodis.BatchReport, options cliOptions, format whodis.Format, color string, details bool, stderr io.Writer) error {
	if options.whyFinding != "" {
		matches := collectFindingExplanations(batch.Reports, options.whyFinding)
		asJSON := format == whodis.FormatJSON || format == whodis.FormatNDJSON
		code := writeFindingExplanations(writer, stderr, matches, asJSON)
		if code == 3 {
			return errFindingNotFound
		}
		if code != 0 {
			return fmt.Errorf("could not render finding explanation")
		}
		return nil
	}
	if len(options.fieldPaths) > 0 {
		return renderDotPathProjections(writer, inputs, batch, options.fieldPaths, format)
	}
	return renderBatchOutput(writer, inputs, batch, options.fields, format, color, details)
}

var errFindingNotFound = errors.New("finding ID was not found")

func renderBatchOutput(writer io.Writer, inputs []string, batch whodis.BatchReport, fields []whodis.ProjectionField, format whodis.Format, color string, details bool) error {
	renderOptions := whodis.RenderOptions{Color: color, Details: details, Width: cliOutputWidth(writer)}
	if len(fields) == 0 {
		return whodis.RenderBatchReport(writer, batch, format, renderOptions)
	}
	legacy := whodis.BatchResult{SchemaVersion: 1, Items: make([]whodis.BatchItem, len(batch.Reports))}
	for index := range batch.Reports {
		report := &batch.Reports[index]
		legacy.Items[index].Input = inputs[index]
		if report.Registration != nil {
			result := report.Registration.AsLookupResult(report.Subject, report.ObservedAt)
			legacy.Items[index].Result = &result
		} else if len(report.Errors) > 0 {
			legacy.Items[index].Error = &whodis.BatchError{Kind: report.Errors[0].Kind, Message: report.Errors[0].Message}
		}
	}
	return whodis.RenderBatch(writer, legacy, format, whodis.BatchRenderOptions{RenderOptions: renderOptions, Fields: fields})
}

type dotPathProjectionItem struct {
	Target string         `json:"target" yaml:"target"`
	Values map[string]any `json:"values" yaml:"values"`
	Error  string         `json:"error,omitempty" yaml:"error,omitempty"`
}

type dotPathProjectionBatch struct {
	SchemaVersion int                     `json:"schema_version" yaml:"schema_version"`
	Fields        []string                `json:"fields" yaml:"fields"`
	Items         []dotPathProjectionItem `json:"items" yaml:"items"`
}

func makeDotPathProjection(inputs []string, batch whodis.BatchReport, paths []string) dotPathProjectionBatch {
	projected := dotPathProjectionBatch{SchemaVersion: batch.SchemaVersion, Fields: append([]string(nil), paths...), Items: make([]dotPathProjectionItem, len(batch.Reports))}
	for index := range batch.Reports {
		target := batch.Reports[index].Subject.Canonical
		if index < len(inputs) && inputs[index] != "" {
			target = inputs[index]
		}
		item := dotPathProjectionItem{Target: target, Values: whodis.ProjectReportFields(batch.Reports[index], paths)}
		for _, operationError := range batch.Reports[index].Errors {
			if item.Error != "" {
				item.Error += "; "
			}
			item.Error += string(operationError.Kind) + ": " + operationError.Message
		}
		projected.Items[index] = item
	}
	return projected
}

func renderDotPathProjections(writer io.Writer, inputs []string, batch whodis.BatchReport, paths []string, format whodis.Format) error {
	projected := makeDotPathProjection(inputs, batch, paths)
	switch format {
	case whodis.FormatJSON:
		encoder := json.NewEncoder(writer)
		encoder.SetIndent("", "  ")
		return encoder.Encode(projected)
	case whodis.FormatYAML:
		payload, err := yaml.Marshal(projected)
		if err != nil {
			return err
		}
		_, err = writer.Write(payload)
		return err
	case whodis.FormatNDJSON:
		encoder := json.NewEncoder(writer)
		for _, item := range projected.Items {
			if err := encoder.Encode(item); err != nil {
				return err
			}
		}
		return nil
	case whodis.FormatCSV:
		return renderDotPathCSV(writer, projected)
	case whodis.FormatMarkdown:
		_, err := io.WriteString(writer, renderDotPathMarkdown(projected))
		return err
	case whodis.FormatRaw:
		return fmt.Errorf("raw output cannot be combined with -F/--fields")
	default:
		return renderDotPathPlain(writer, projected)
	}
}

func renderDotPathCSV(writer io.Writer, projected dotPathProjectionBatch) error {
	csvWriter := csv.NewWriter(writer)
	header := append([]string{"target"}, projected.Fields...)
	header = append(header, "error")
	if err := csvWriter.Write(header); err != nil {
		return err
	}
	for _, item := range projected.Items {
		row := []string{item.Target}
		for _, path := range projected.Fields {
			row = append(row, projectionCell(item.Values[path]))
		}
		row = append(row, item.Error)
		if err := csvWriter.Write(row); err != nil {
			return err
		}
	}
	csvWriter.Flush()
	return csvWriter.Error()
}

func renderDotPathMarkdown(projected dotPathProjectionBatch) string {
	var builder strings.Builder
	header := append([]string{"target"}, projected.Fields...)
	builder.WriteString("| " + strings.Join(header, " | ") + " |\n")
	separator := make([]string, len(header))
	for index := range separator {
		separator[index] = "---"
	}
	builder.WriteString("| " + strings.Join(separator, " | ") + " |\n")
	for _, item := range projected.Items {
		row := []string{item.Target}
		for _, path := range projected.Fields {
			row = append(row, projectionCell(item.Values[path]))
		}
		for index, cell := range row {
			row[index] = strings.ReplaceAll(strings.ReplaceAll(cell, "|", "\\|"), "\n", " ")
		}
		builder.WriteString("| " + strings.Join(row, " | ") + " |\n")
	}
	return builder.String()
}

func renderDotPathPlain(writer io.Writer, projected dotPathProjectionBatch) error {
	if len(projected.Fields) == 1 {
		path := projected.Fields[0]
		for _, item := range projected.Items {
			for _, value := range projectionLines(item.Values[path]) {
				if _, err := io.WriteString(writer, value+"\n"); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, item := range projected.Items {
		cells := []string{item.Target}
		for _, path := range projected.Fields {
			cells = append(cells, projectionCell(item.Values[path]))
		}
		if item.Error != "" {
			cells = append(cells, item.Error)
		}
		if _, err := io.WriteString(writer, strings.Join(cells, "\t")+"\n"); err != nil {
			return err
		}
	}
	return nil
}

func projectionLines(value any) []string {
	switch typed := value.(type) {
	case nil:
		return nil
	case []any:
		var values []string
		for _, child := range typed {
			values = append(values, projectionLines(child)...)
		}
		return values
	default:
		return []string{projectionCell(typed)}
	}
}

func projectionCell(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return typed
	case []any:
		cells := make([]string, 0, len(typed))
		for _, child := range typed {
			cells = append(cells, projectionCell(child))
		}
		return strings.Join(cells, "; ")
	default:
		payload, err := json.Marshal(typed)
		if err != nil {
			return fmt.Sprint(typed)
		}
		return string(payload)
	}
}

func runStreamingTask(ctx context.Context, engine *whodis.Engine, inputs []string, operation whodis.Operation, options cliOptions, registration whodis.LookupOptions, dnsOptions whodis.DNSOptions, otxToken string, format whodis.Format, stdout, stderr io.Writer, runtime cliRuntime) int {
	remaining := inputs
	needsLeadingNewline := false
	if options.resume != "" {
		completed, needsNewline, err := loadResumeState(options.resume)
		if err != nil {
			fmt.Fprintln(stderr, "whodis:", err)
			return 1
		}
		needsLeadingNewline = needsNewline
		remaining = filterRemainingInputs(inputs, operation, completed)
		if len(remaining) == 0 {
			return 0
		}
	}

	writer, closeWriter, err := openStreamOutput(options, needsLeadingNewline, stdout)
	if err != nil {
		fmt.Fprintln(stderr, "whodis:", err)
		return 1
	}
	emitReport, err := newStreamReportEmitter(writer, format, options.schemaVersion, options.redact)
	if err != nil {
		if options.resume != "" {
			_ = closeWriter()
		} else {
			abortOutput(writer)
		}
		fmt.Fprintln(stderr, "whodis: could not render output:", err)
		return 1
	}

	progress := newCLIProgressReporter(stderr, runtime, len(inputs) > 1)
	workers := min(options.jobs, len(remaining))
	if workers < 1 {
		workers = 1
	}

	feedCtx, stopFeeding := context.WithCancel(ctx)
	requestsChan, feederDone := startRequestStream(feedCtx, remaining, operation, options, registration, dnsOptions, otxToken)

	var (
		emitted         int
		failures        int
		singleErrorKind whodis.ErrorKind
		writeErr        error
	)
	streamErr := engine.RunStream(ctx, requestsChan, whodis.StreamOptions{Workers: workers}, func(item whodis.StreamItem) error {
		if ctx.Err() != nil && reportIsOnlyCanceled(item.Report) {
			return nil
		}
		if err := emitReport(item.Report); err != nil {
			writeErr = err
			return err
		}
		emitted++
		if len(item.Report.Errors) > 0 {
			failures++
			if len(remaining) == 1 && singleErrorKind == "" {
				singleErrorKind = item.Report.Errors[0].Kind
			}
		}
		progress.Update(emitted, len(remaining), item.Report.Subject.Canonical)
		return nil
	})
	stopFeeding()
	<-feederDone
	progress.Finish()

	return finalizeStreamingResult(writer, closeWriter, options.resume != "", format, emitted, failures, singleErrorKind, writeErr, streamErr, stderr)
}

func startRequestStream(ctx context.Context, inputs []string, operation whodis.Operation, options cliOptions, registration whodis.LookupOptions, dnsOptions whodis.DNSOptions, otxToken string) (<-chan whodis.Request, <-chan struct{}) {
	requestsChan := make(chan whodis.Request)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(requestsChan)
		refreshedKinds := make(map[string]bool)
		for _, input := range inputs {
			request := buildEngineRequest(input, operation, options, registration, dnsOptions, otxToken)
			if request.Registration.RefreshBootstrap {
				if bucket := streamBootstrapBucket(input, operation); bucket != "" {
					if refreshedKinds[bucket] {
						request.Registration.RefreshBootstrap = false
					} else {
						refreshedKinds[bucket] = true
					}
				}
			}
			select {
			case requestsChan <- request:
			case <-ctx.Done():
				return
			}
		}
	}()
	return requestsChan, done
}

func streamBootstrapBucket(input string, operation whodis.Operation) string {
	subject, err := whodis.ParseSubject(input, operation)
	if err != nil {
		return ""
	}
	switch subject.Kind {
	case whodis.SubjectASN:
		return "asn"
	case whodis.SubjectIP, whodis.SubjectPrefix:
		if strings.Contains(subject.Canonical, ":") {
			return "ipv6"
		}
		return "ipv4"
	default:
		return "dns"
	}
}

func openStreamOutput(options cliOptions, needsLeadingNewline bool, stdout io.Writer) (io.Writer, func() error, error) {
	if options.resume != "" {
		output, err := openResumeOutput(options.resume, needsLeadingNewline)
		if err != nil {
			return nil, nil, err
		}
		return output, output.close, nil
	}
	return openOutput(options.output, options.force, stdout)
}

func newStreamReportEmitter(writer io.Writer, format whodis.Format, schemaVersion int, redact bool) (func(whodis.Report) error, error) {
	transform := func(report whodis.Report) whodis.Report {
		report = applyCLISchemaVersion(whodis.BatchReport{Reports: []whodis.Report{report}}, schemaVersion).Reports[0]
		if redact {
			report = whodis.RedactReport(report)
		}
		return report
	}
	if format == whodis.FormatCSV {
		csvWriter := csv.NewWriter(writer)
		if err := csvWriter.Write(whodis.ReportCSVHeader()); err != nil {
			return nil, err
		}
		csvWriter.Flush()
		if err := csvWriter.Error(); err != nil {
			return nil, err
		}
		if err := flushWriter(writer); err != nil {
			return nil, err
		}
		return func(report whodis.Report) error {
			if err := csvWriter.Write(whodis.ReportCSVRow(transform(report))); err != nil {
				return err
			}
			csvWriter.Flush()
			if err := csvWriter.Error(); err != nil {
				return err
			}
			return flushWriter(writer)
		}, nil
	}
	return func(report whodis.Report) error {
		payload, err := json.Marshal(transform(report))
		if err != nil {
			return err
		}
		payload = append(payload, '\n')
		if _, err := writer.Write(payload); err != nil {
			return err
		}
		return flushWriter(writer)
	}, nil
}

func flushWriter(writer io.Writer) error {
	if flusher, ok := writer.(interface{ Flush() error }); ok {
		return flusher.Flush()
	}
	return nil
}

func finalizeStreamingResult(writer io.Writer, closeWriter func() error, isResume bool, format whodis.Format, emitted, failures int, singleErrorKind whodis.ErrorKind, writeErr, streamErr error, stderr io.Writer) int {
	if writeErr != nil {
		if isResume {
			_ = closeWriter()
		} else {
			abortOutput(writer)
		}
		fmt.Fprintln(stderr, "whodis: could not render output:", writeErr)
		return 1
	}
	if streamErr != nil {
		if isResume || emitted > 0 {
			if err := closeWriter(); err != nil {
				fmt.Fprintln(stderr, "whodis: could not finalize output:", err)
				return 1
			}
		} else {
			abortOutput(writer)
		}
		printLookupError(stderr, streamErr, format)
		return exitCode(streamErr)
	}
	if err := closeWriter(); err != nil {
		fmt.Fprintln(stderr, "whodis: could not finalize output:", err)
		return 1
	}
	return reportFailureSummary(stderr, emitted, failures, singleErrorKind)
}

func reportFailureSummary(stderr io.Writer, total, failures int, singleErrorKind whodis.ErrorKind) int {
	if failures == 0 {
		return 0
	}
	fmt.Fprintf(stderr, "whodis: %d of %d operations completed with errors\n", failures, total)
	if total == 1 {
		switch singleErrorKind {
		case whodis.ErrorInvalidInput:
			return 2
		case whodis.ErrorNotFound:
			return 3
		case whodis.ErrorRateLimited:
			return 4
		}
	}
	return 1
}

func reportIsOnlyCanceled(report whodis.Report) bool {
	if len(report.Errors) == 0 || report.Registration != nil || report.DNS != nil || report.Diagnosis != nil || report.Investigation != nil {
		return false
	}
	for _, opErr := range report.Errors {
		if opErr.Kind != whodis.ErrorCanceled {
			return false
		}
	}
	return true
}

const maxResumeLineBytes = 16 << 20

type resumeKey struct {
	canonical string
	operation whodis.Operation
}

func loadResumeState(path string) (map[resumeKey]bool, bool, error) {
	file, err := os.Open(path) // #nosec G304 -- user-supplied --resume path.
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("could not open resume file %s: %w", path, err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, false, fmt.Errorf("could not inspect resume file %s: %w", path, err)
	}
	if info.IsDir() {
		return nil, false, fmt.Errorf("resume path %s is a directory", path)
	}

	needsLeadingNewline := false
	if info.Size() > 0 {
		var last [1]byte
		if _, err := file.ReadAt(last[:], info.Size()-1); err != nil {
			return nil, false, fmt.Errorf("could not inspect tail of resume file %s: %w", path, err)
		}
		needsLeadingNewline = last[0] != '\n'
	}

	completed := make(map[resumeKey]bool)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), maxResumeLineBytes)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var report whodis.Report
		if err := json.Unmarshal([]byte(line), &report); err != nil {
			return nil, false, fmt.Errorf("could not parse resume file %s line %d: %w", path, lineNumber, err)
		}
		if len(report.Errors) == 0 && report.Subject.Canonical != "" && report.Operation != "" {
			completed[resumeKey{canonical: report.Subject.Canonical, operation: report.Operation}] = true
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, false, fmt.Errorf("could not read resume file %s: %w", path, err)
	}
	return completed, needsLeadingNewline, nil
}

func filterRemainingInputs(inputs []string, operation whodis.Operation, completed map[resumeKey]bool) []string {
	if len(completed) == 0 {
		return inputs
	}
	remaining := make([]string, 0, len(inputs))
	for _, input := range inputs {
		subject, err := whodis.ParseSubject(input, operation)
		if err == nil && completed[resumeKey{canonical: subject.Canonical, operation: operation}] {
			continue
		}
		remaining = append(remaining, input)
	}
	return remaining
}

type resumeOutput struct {
	file                *os.File
	needsLeadingNewline bool
	closed              bool
}

func openResumeOutput(path string, needsLeadingNewline bool) (*resumeOutput, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- user-supplied --resume output path.
	if err != nil {
		return nil, fmt.Errorf("could not open resume file %s: %w", path, err)
	}
	return &resumeOutput{file: file, needsLeadingNewline: needsLeadingNewline}, nil
}

func (output *resumeOutput) Write(payload []byte) (int, error) {
	if output == nil || output.file == nil || output.closed {
		return 0, os.ErrClosed
	}
	if output.needsLeadingNewline {
		if _, err := output.file.Write([]byte{'\n'}); err != nil {
			return 0, err
		}
		output.needsLeadingNewline = false
	}
	return output.file.Write(payload)
}

func (output *resumeOutput) close() error {
	if output == nil || output.file == nil || output.closed {
		return nil
	}
	output.closed = true
	syncErr := output.file.Sync()
	closeErr := output.file.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

type cliProgressReporter struct {
	mu       sync.Mutex
	writer   io.Writer
	enabled  bool
	interval time.Duration
	lastEmit time.Time
	emitted  bool
}

func newCLIProgressReporter(stderr io.Writer, runtime cliRuntime, enabled bool) *cliProgressReporter {
	if !enabled || stderr == nil || runtime.isTerminal == nil || !runtime.isTerminal(stderr) {
		return &cliProgressReporter{}
	}
	return &cliProgressReporter{
		writer:   stderr,
		enabled:  true,
		interval: runtime.effectiveProgressInterval(),
	}
}

func (reporter *cliProgressReporter) Update(completed, total int, target string) {
	if reporter == nil || !reporter.enabled {
		return
	}
	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	now := time.Now()
	if reporter.emitted && completed < total && now.Sub(reporter.lastEmit) < reporter.interval {
		return
	}
	reporter.lastEmit = now
	reporter.emitted = true
	fmt.Fprintf(reporter.writer, "\r\x1b[Kwhodis: %d/%d %s", completed, total, target)
}

func (reporter *cliProgressReporter) Finish() {
	if reporter == nil || !reporter.enabled {
		return
	}
	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	if !reporter.emitted {
		return
	}
	reporter.emitted = false
	fmt.Fprint(reporter.writer, "\r\x1b[K")
}

func resolvedVersion() string {
	buildInfo, ok := debug.ReadBuildInfo()
	return resolveVersion(version, buildInfo, ok)
}

func resolveVersion(injected string, buildInfo *debug.BuildInfo, buildInfoOK bool) string {
	if injected = normalizeVersion(injected); isReleaseVersion(injected) {
		return injected
	}
	if buildInfoOK && buildInfo != nil {
		if moduleVersion := normalizeVersion(buildInfo.Main.Version); isReleaseVersion(moduleVersion) {
			return moduleVersion
		}
	}
	return "dev"
}

func normalizeVersion(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 1 && value[0] == 'v' && value[1] >= '0' && value[1] <= '9' {
		return value[1:]
	}
	return value
}

func isReleaseVersion(value string) bool {
	return value != "" && value != "dev" && value != "(devel)"
}

func parseArgs(args []string) (cliOptions, error) {
	return parseCLIArgs(args)
}
func parseCommandPrefix(args []string, options *cliOptions, appendField func(whodis.ProjectionField)) ([]string, error) {
	if len(args) == 0 || args[0] == "--" || strings.HasPrefix(args[0], "-") {
		return args, nil
	}
	index := 0
	switch args[index] {
	case string(whodis.ProtocolRDAP), string(whodis.ProtocolWHOIS), string(whodis.ProtocolRWHOIS):
		options.protocol, options.protocolSet = whodis.Protocol(args[index]), true
		index++
	}
	if index >= len(args) || args[index] == "--" || strings.HasPrefix(args[index], "-") {
		return args[index:], nil
	}
	switch args[index] {
	case "lookup":
		options.task = taskLookup
		index++
	case "inspect":
		options.task = taskScan
		index++
	case "registration":
		options.task = taskLookup
		index++
	case "dns":
		index++
		if index >= len(args) || args[index] == "--help" || args[index] == "-h" {
			options.help = true
			options.task = taskDNSQuery
			if index < len(args) {
				index++
			}
			return args[index:], nil
		}
		switch args[index] {
		case "query":
			options.task = taskDNSQuery
		case "inventory":
			options.task = taskDNSInventory
		case "compare":
			options.task = taskDNSCompare
		case "trace":
			options.task = taskDNSTrace
		case "transfer":
			options.task = taskDNSTransfer
		default:
			return nil, fmt.Errorf("dns requires query, inventory, compare, trace, or transfer")
		}
		index++
	case "diagnose":
		options.task = taskDiagnose
		index++
	case "investigate":
		options.task = taskInvestigate
		index++
	case string(taskScan):
		options.task = taskScan
		index++
	case string(taskAXFR):
		options.task = taskAXFR
		index++
	case string(taskExpires):
		options.task = taskExpires
		appendField(whodis.FieldExpiration)
		index++
	case string(taskGet):
		options.task = taskGet
		index++
		if index >= len(args) || args[index] == "--help" || args[index] == "-h" {
			if index < len(args) {
				options.help = true
				index++
			}
			return args[index:], nil
		}
		if strings.HasPrefix(args[index], "-") || args[index] == "--" {
			return nil, fmt.Errorf("get requires a comma-separated field list")
		}
		if err := parseFieldList(args[index], appendField); err != nil {
			return nil, err
		}
		index++
	}
	return args[index:], nil
}

func parseFieldList(value string, appendField func(whodis.ProjectionField)) error {
	for _, name := range strings.Split(value, ",") {
		field, err := whodis.ParseProjectionField(name)
		if err != nil {
			return err
		}
		appendField(field)
	}
	return nil
}

func splitCommaValues(value string) []string {
	var result []string
	for _, entry := range strings.Split(value, ",") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry != "" {
			result = append(result, entry)
		}
	}
	return result
}

func validateCLIOptions(options cliOptions) error {
	validators := []func(cliOptions) error{
		validateRegistrationCLIOptions,
		validateDNSCLIOptions,
		validateInvestigationCLIOptions,
		validatePowerUserCLIOptions,
		validateTransferCLIOptions,
		validateSnapshotCLIOptions,
		validateResumeCLIOptions,
	}
	for _, validate := range validators {
		if err := validate(options); err != nil {
			return err
		}
	}
	return nil
}
func supportsDNSOptions(task cliTask) bool {
	switch task {
	case taskScan, taskAXFR, taskDNSQuery, taskDNSInventory, taskDNSCompare, taskDNSTrace, taskDNSTransfer, taskDiagnose, taskInvestigate:
		return true
	default:
		return false
	}
}

func isSingleDNSOperation(task cliTask) bool {
	switch task {
	case taskDNSQuery, taskDNSCompare, taskDNSTrace, taskDNSTransfer:
		return true
	default:
		return false
	}
}

func taskDNSMode(task cliTask) whodis.DNSMode {
	switch task {
	case taskScan:
		return whodis.DNSScan
	case taskAXFR:
		return whodis.DNSAXFR
	default:
		return whodis.DNSOff
	}
}

func validateTaskTargets(inputs []string, task cliTask) error {
	operation := whodis.OperationRegistration
	switch task {
	case taskScan:
		operation = whodis.OperationInspect
	case taskAXFR, taskDNSTransfer:
		operation = whodis.OperationDNSTransfer
	case taskDNSQuery:
		operation = whodis.OperationDNSQuery
	case taskDNSInventory:
		operation = whodis.OperationDNSInventory
	case taskDNSCompare:
		operation = whodis.OperationDNSCompare
	case taskDNSTrace:
		operation = whodis.OperationDNSTrace
	case taskDiagnose:
		operation = whodis.OperationDiagnose
	case taskInvestigate:
		operation = whodis.OperationInvestigate
	}
	for _, input := range inputs {
		if _, err := whodis.ParseSubject(input, operation); err != nil {
			return err
		}
	}
	return nil
}

func resolveInputs(options cliOptions, runtime cliRuntime) ([]string, error) {
	var inputs []string
	stdinUsed := false
	readSource := func(reader io.Reader, description string) error {
		if reader == nil {
			return fmt.Errorf("could not read %s", description)
		}
		values, err := readTargetLines(reader)
		if err != nil {
			return fmt.Errorf("could not read %s: %w", description, err)
		}
		inputs = append(inputs, values...)
		return nil
	}
	for _, source := range options.inputSources {
		if source.path == "" {
			inputs = append(inputs, source.target)
			continue
		}
		if source.path == "-" {
			if stdinUsed {
				return nil, fmt.Errorf("standard input can only be used once")
			}
			stdinUsed = true
			if err := readSource(runtime.stdin, "standard input"); err != nil {
				return nil, err
			}
			continue
		}
		file, err := os.Open(source.path)
		if err != nil {
			return nil, fmt.Errorf("could not open input file %s: %w", source.path, err)
		}
		err = readSource(file, source.path)
		closeErr := file.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, fmt.Errorf("could not close input file %s: %w", source.path, closeErr)
		}
	}
	if len(options.inputSources) == 0 && runtime.stdin != nil && runtime.stdinIsTerminal != nil && !runtime.stdinIsTerminal() {
		if err := readSource(runtime.stdin, "standard input"); err != nil {
			return nil, err
		}
	}
	return inputs, nil
}

func readTargetLines(reader io.Reader) ([]string, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4<<10), 1<<20)
	var inputs []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		inputs = append(inputs, line)
	}
	return inputs, scanner.Err()
}

func chooseFormat(options cliOptions, stdout io.Writer, runtime cliRuntime) (whodis.Format, error) {
	if options.formatSet {
		return whodis.ParseFormat(options.format)
	}
	if options.output != "" && options.output != "-" {
		extension := strings.TrimPrefix(strings.ToLower(filepath.Ext(options.output)), ".")
		if extension != "" {
			if format, err := whodis.ParseFormat(extension); err == nil {
				return format, nil
			}
		}
		return whodis.FormatPlain, nil
	}
	if options.resume != "" {
		return whodis.FormatNDJSON, nil
	}
	if value := strings.TrimSpace(runtime.getenv(formatEnvironmentVariable)); value != "" {
		format, err := whodis.ParseFormat(value)
		if err != nil {
			return "", fmt.Errorf("invalid %s value: %w", formatEnvironmentVariable, err)
		}
		return format, nil
	}
	if len(options.fields) > 0 || len(options.fieldPaths) > 0 {
		if runtime.isTerminal(stdout) {
			return whodis.FormatPretty, nil
		}
		return whodis.FormatPlain, nil
	}
	config, exists, err := loadOptionalUserConfig(runtime)
	if err != nil {
		return "", &savedConfigError{err: err}
	}
	if exists && strings.TrimSpace(config.Format) != "" {
		format, canonical, err := parsePersistentFormat(config.Format)
		if err != nil {
			path, pathErr := configFilePath(runtime)
			if pathErr != nil {
				return "", pathErr
			}
			return "", &savedConfigError{err: fmt.Errorf("invalid format in config %s: %w", path, err)}
		}
		if canonical != "auto" {
			return format, nil
		}
	}
	if runtime.isTerminal(stdout) {
		return whodis.FormatPretty, nil
	}
	return whodis.FormatPlain, nil
}

func choosePresentation(options cliOptions, format whodis.Format, runtime cliRuntime) (string, bool, error) {
	color := "auto"
	if options.colorSet {
		color = options.color
	}
	details := false
	if options.detailsSet {
		details = options.details
	}

	usesColor := format == whodis.FormatPretty || format == whodis.FormatTree
	usesDetails := format == whodis.FormatPretty || format == whodis.FormatTree || format == whodis.FormatGeekBoys
	if (!usesColor || options.colorSet) && (!usesDetails || options.detailsSet) {
		return color, details, nil
	}
	config, exists, err := loadOptionalUserConfig(runtime)
	if err != nil {
		return "", false, &savedConfigError{err: err}
	}
	if !exists {
		return color, details, nil
	}
	if usesColor && !options.colorSet && strings.TrimSpace(config.Color) != "" {
		color, err = parsePersistentColor(config.Color)
		if err != nil {
			return "", false, savedPreferenceError(runtime, "color", err)
		}
	}
	if usesDetails && !options.detailsSet && config.Details != nil {
		details = *config.Details
	}
	return color, details, nil
}

func savedPreferenceError(runtime cliRuntime, preference string, err error) error {
	path, pathErr := configFilePath(runtime)
	if pathErr != nil {
		return &savedConfigError{err: pathErr}
	}
	return &savedConfigError{err: fmt.Errorf("invalid %s in config %s: %w", preference, path, err)}
}

func writerIsTerminal(writer io.Writer) bool {
	type fileDescriptor interface {
		Fd() uintptr
	}
	output, ok := writer.(fileDescriptor)
	return ok && term.IsTerminal(int(output.Fd()))
}

func cliOutputWidth(writer io.Writer) int {
	type fileDescriptor interface {
		Fd() uintptr
	}
	output, ok := writer.(fileDescriptor)
	if !ok || !term.IsTerminal(int(output.Fd())) {
		return 0
	}
	width, _, err := term.GetSize(int(output.Fd()))
	if err != nil {
		return 0
	}
	return width
}

func standardInputIsTerminal() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

func openOutput(path string, force bool, stdout io.Writer) (io.Writer, func() error, error) {
	if path == "" || path == "-" {
		return stdout, func() error { return nil }, nil
	}
	info, err := os.Lstat(path) // #nosec G703 -- explicit user-supplied output path.
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("could not inspect %s: %w", path, err)
	}
	if info != nil && !force {
		return nil, nil, fmt.Errorf("could not open %s: file exists (use --force to replace it)", path)
	}
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".whodis-output-*.tmp")
	if err != nil {
		return nil, func() error { return nil }, fmt.Errorf("could not create temporary output beside %s: %w", path, err)
	}
	output := &atomicOutput{file: file, temporary: file.Name(), destination: path, force: force}
	return output, output.commit, nil
}

type atomicOutput struct {
	file        *os.File
	temporary   string
	destination string
	finished    bool
	force       bool
}

func (output *atomicOutput) Write(payload []byte) (int, error) {
	if output == nil || output.file == nil || output.finished {
		return 0, os.ErrClosed
	}
	return output.file.Write(payload)
}

func (output *atomicOutput) commit() error {
	if output == nil || output.finished {
		return nil
	}
	defer output.abort()
	if output.force && runtime.GOOS != "windows" {
		info, err := os.Lstat(output.destination)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if info != nil && info.Mode().IsRegular() {
			// Keep private output within the existing owner's permissions.
			if err := output.file.Chmod(0o600 & info.Mode().Perm()); err != nil {
				return err
			}
		}
	}
	if err := output.file.Sync(); err != nil {
		return err
	}
	if err := output.file.Close(); err != nil {
		return err
	}
	if output.force {
		if err := replaceConfigFile(output.temporary, output.destination); err != nil {
			return err
		}
		output.finished = true
		return nil
	}
	return os.Link(output.temporary, output.destination)
}

func (output *atomicOutput) abort() {
	if output == nil || output.finished {
		return
	}
	output.finished = true
	_ = output.file.Close()
	// #nosec G703 -- temporary is captured directly from CreateTemp.
	_ = os.Remove(output.temporary)
}

func abortOutput(writer io.Writer) {
	if output, ok := writer.(*atomicOutput); ok {
		output.abort()
	}
}

func printLookupError(writer io.Writer, err error, format whodis.Format) {
	var lookup *whodis.LookupError
	if !errors.As(err, &lookup) {
		fmt.Fprintln(writer, "whodis:", err)
		return
	}
	if format == whodis.FormatJSON {
		_ = json.NewEncoder(writer).Encode(map[string]any{"error": map[string]string{"kind": string(lookup.Kind), "message": lookup.Error()}})
		return
	}
	if format == whodis.FormatYAML {
		payload, _ := yaml.Marshal(map[string]any{"error": map[string]string{"kind": string(lookup.Kind), "message": lookup.Error()}})
		_, _ = writer.Write(payload)
		return
	}
	fmt.Fprintln(writer, "whodis:", lookup.Error())
}

func exitCode(err error) int {
	var lookup *whodis.LookupError
	if !errors.As(err, &lookup) {
		return 1
	}
	switch lookup.Kind {
	case whodis.ErrorInvalidInput:
		return 2
	case whodis.ErrorNotFound:
		return 3
	case whodis.ErrorRateLimited:
		return 4
	default:
		return 1
	}
}

func printUsage(writer io.Writer) {
	fmt.Fprint(writer, `Usage:
  whodis <target>
  whodis registration <target...>
  whodis inspect <domain...>
  whodis dns query <name> [TYPE...]
  whodis dns inventory <domain...>
  whodis dns compare <name> [TYPE...]
  whodis dns trace <name> [TYPE]
  whodis dns transfer <zone>
  whodis diagnose <domain...>
  whodis investigate <domain...>
  whodis pivot --to <kinds> [-i <report.json|->] [target...]
  whodis data status|refresh|import ...
  whodis explain <finding-id> [-i <report.json|->]
  whodis check <target...> [--scrutiny basic|standard|strict]
  whodis snapshot <list|show|remove|export|import|path> ...
  whodis diff <snapshot-a> <snapshot-b>|--live
  whodis expires <target...>
  whodis get <fields> <target...>
  whodis config
  whodis completion bash|zsh|fish|powershell
  whodis help [command|guide-topic]

Targets: domain names, IPv4/IPv6 addresses or CIDRs, and ASNs (AS15169).

Commands:
  (none), registration      automatic RDAP/WHOIS/RWhois registration lookup
  inspect                   registration plus public DNS inventory
  dns query                 arbitrary DNS types/classes through selected resolvers
  dns inventory             practical public record discovery for one or more domains
  dns compare               normalized answers across multiple resolvers
  dns trace                 iterative root-to-authority delegation trace
  dns transfer              explicit AXFR/IXFR, with optional TSIG and TLS
  diagnose                  bounded DNS, web, TLS, mail, and service checks
  investigate               evidence-backed web stack and infrastructure profile
  pivot                     extract composable follow-up targets from reports
  data                      manage local cloud/CDN IP range data
  explain                   explain a finding from a saved report
  check                     evaluate live or saved state against health policy
  snapshot                  save and manage secret-free observations
  diff                      compare snapshots or a snapshot with live state
  expires, get              compact registration projections for batch use

Output (use -f/--format or one shortcut):
  dashboard  tree  geekboys  plain  json  yaml  csv  ndjson  markdown  raw

Common options:
  -i, --input <file|->      add newline-delimited targets; - reads standard input
  -F, --fields <paths>      comma-separated dot-path projections for any operation
  -o, --output <file|->     write to a file; format is inferred from its extension
  -f, --format <name>       select output format explicitly
  -j, --jobs <count>        concurrent batch lookups (default: 4; range: 1-32)
      --timeout <duration>  request timeout (default: 15s)
      --color <mode>        auto (default), always, or never
      --details             expand notices in visual output
      --summary             summarize notices in visual output
      --force               overwrite an existing output file or evidence bundle
      --why <finding-id>    print detailed evidence for one finding; absent IDs exit 3
      --bundle <dir|zip>    write a chain-of-custody evidence bundle
      --redact              strip contact PII, raw sources, and private/local resolvers
      --schema 5|6          emit schema version 6 (default) or legacy-compatible 5
      --resume <file>       resume an NDJSON run, skipping targets already completed
      --save                save a reusable, secret-free snapshot
      --label <name>        label a snapshot saved with --save (requires --save)
      --allow-private       allow derived referrals and diagnostic targets on private networks
      --allow-insecure-http allow automatic RDAP over HTTP
  -h, --help                show this help
      --version             show version

Registration routing:
      --server <endpoint>   explicit endpoint; requires rdap, whois, or rwhois
      --strict              do not fall back to another registration protocol
      --try-both            fall back after any protocol error
      --refresh             refresh IANA RDAP service data

DNS:
      --resolver <URI>      repeatable: system, udp/tcp/tls/https/h3/doq or sdns stamp
      --strategy <name>     first, all, fastest, random, or consensus
      --class <CLASS>       named or numeric DNS class (default: IN)
      --dnssec              request DNSSEC records
      --no-dnssec           override a saved DNSSEC default for this command
      --bufsize <bytes>     EDNS UDP payload size (default: 1232)
      --nsid                request EDNS Name Server Identifier
      --ecs <prefix>        send an explicit EDNS Client Subnet
      --cookie <hex>        send an explicit EDNS cookie
      --padding <bytes>     add EDNS padding
      --no-recursion        clear the recursion-desired bit
      --checking-disabled   set the DNSSEC checking-disabled bit
      --globalping          explicitly opt in to remote Globalping DNS probes
      --from <location>     repeatable Globalping location selector
      --limit <count>       Globalping probe limit (1-10; default: 3)

Investigation (explicit third-party enrichment is off by default):
      --enrich otx,rpki,ct query optional OTX, RPKI, and certificate-transparency enrichments
      --cloud-ranges       opt in to local cloud/CDN range enrichment (off by default)
      --no-cloud-ranges    override a saved cloud-ranges preference for this run
      --related-limit <n>  retain 1-100 related observations (default: 25)
      --research-links <selection>
                           core, all, off, or comma-separated provider IDs
      --investigation-link <template|off>
                           optional custom HTTPS pivot containing {type} and {value}
      --otx-endpoint <url> override the OTX API base URL
      --rpki-endpoint <url> override the RPKI enrichment endpoint
      --ct-endpoint <url>  override the certificate-transparency endpoint

Environment:
  WHODIS_FORMAT             default output format when no shortcut or file inference applies
  WHODIS_OTX_API_KEY        optional OTX API key; never saved in Whodis configuration

Examples:
  whodis example.com
  whodis dns query example.com A AAAA MX
  whodis dns compare example.com A --resolver system --resolver https://1.1.1.1/dns-query
  whodis dns trace example.com NS
  whodis diagnose example.com --json
  whodis investigate example.com
  whodis investigate example.com --enrich otx,rpki,ct --json
  whodis pivot --to ns,mx example.com
  whodis pivot --to ip,related -i report.ndjson
  whodis explain dnssec.validation -i report.json
  whodis data status --json
  whodis inspect example.com --tree
  whodis inspect example.com --save --label production
  whodis diff production --live
  whodis check example.com --scrutiny strict
  whodis expires google.com yahoo.com
  whodis get expiration,registrar -i domains.txt -o results.txt
  printf 'google.com\nyahoo.com\n' | whodis expires
  whodis whois example.cc --strict
  whodis rwhois get status 23.228.169.1 --server rwhois.example.net
  whodis -- config
  whodis config
`)
	printGuideTopics(writer)
}

func printGuideTopics(writer io.Writer) {
	values, err := helpdocs.Topics()
	if err != nil {
		return
	}
	fmt.Fprintln(writer, "\nOffline guide topics:")
	for _, topic := range values {
		fmt.Fprintf(writer, "  %-16s %s\n", topic.ID, topic.Summary)
	}
	fmt.Fprintln(writer, "\nFull documentation: https://github.com/Alex9001/whodis#readme")
}

func printTaskUsage(writer io.Writer, task cliTask) {
	switch task {
	case taskScan:
		fmt.Fprint(writer, `Usage: whodis [rdap|whois|rwhois] inspect <domain> [<domain> ...] [options]

Looks up registration data and public DNS records (A, AAAA, CNAME, MX, NS, TXT, CAA, and more).
Only domain targets are accepted. Use --resolver <host[:port]> to choose the DNS resolver.

Example: whodis inspect example.com --tree
`)
	case taskAXFR:
		fmt.Fprint(writer, `Usage: whodis [rdap|whois|rwhois] axfr <domain> [<domain> ...] [options]

Looks up registration data and attempts an authoritative DNS zone transfer. When transfer is unavailable,
Whodis keeps the regular DNS scan results and reports that limitation in the result.
Only domain targets are accepted. Use --resolver <host[:port]> to choose the DNS resolver.

Example: whodis axfr example.com --json
`)
	case taskExpires:
		fmt.Fprint(writer, `Usage: whodis [rdap|whois|rwhois] expires <target> [<target> ...] [options]

Returns only each target's expiration date. With a terminal it uses a compact grid; redirected output is plain text.

Example: whodis expires google.com yahoo.com -o expirations.txt
`)
	case taskGet:
		fmt.Fprint(writer, `Usage: whodis [rdap|whois|rwhois] get <fields> <target> [<target> ...] [options]

<fields> is a comma-separated list of: expiration, registration, updated, registrar, registry,
status, nameservers, dnssec, protocol.

Example: whodis get expiration,registrar,status google.com yahoo.com --plain
`)
	case taskDNSQuery, taskDNSCompare, taskDNSTrace, taskDNSTransfer:
		printDNSUsage(writer)
	case taskDiagnose:
		printDiagnoseUsage(writer)
	case taskInvestigate:
		printInvestigateUsage(writer)
	default:
		printUsage(writer)
	}
}

func printDNSUsage(writer io.Writer) {
	fmt.Fprint(writer, `Usage:
  whodis dns query <name> [TYPE...] [options]
  whodis dns inventory <name> [<name> ...] [options]
  whodis dns compare <name> [TYPE...] [options]
  whodis dns trace <name> [TYPE] [options]
  whodis dns transfer <zone> [options]

Record types and classes may be mnemonics or numbers (for example HTTPS, TYPE65, IN, CLASS1).
Resolver values may be system, a host/IP, udp://, tcp://, tls://, https://, h3://, doq://,
or a DNSCrypt sdns:// stamp.
Repeat --resolver and choose --strategy first|all|fastest|random|consensus.

Transfer options: --ixfr --serial <number> --tls --tsig-name <name>
                  --tsig-secret-env <name>|--tsig-secret-file <path> --tsig-algorithm <name>

Examples:
  whodis dns query example.com A AAAA MX
  whodis dns compare example.com A --resolver 1.1.1.1 --resolver 8.8.8.8 --strategy consensus
  whodis dns trace example.com A
  whodis dns transfer example.com --json
`)
}

func printDiagnoseUsage(writer io.Writer) {
	fmt.Fprint(writer, `Usage: whodis diagnose <domain> [<domain> ...] [options]

Runs bounded checks derived from the domain's published configuration: registration, delegation and
DNS records, representative IPv4/IPv6 HTTPS reachability, HTTP redirects/status, TLS identity and ALPN,
MX SMTP/EHLO/STARTTLS, mail policies, and advertised SRV services. This is not a generic port scanner.

--trace enables optional path work. --remote opts in to configured remote probes; neither is run by default.

Example: whodis diagnose example.com --dashboard
`)
}

func printInvestigateUsage(writer io.Writer) {
	fmt.Fprint(writer, `Usage: whodis investigate <domain> [<domain> ...] [options]

Builds an evidence-backed technology and infrastructure profile from bounded public DNS, HTTP, TLS,
mail, PTR, and IP-registration observations. The single fetched homepage also produces a score-free
snapshot of delivery, basic SEO, security headers, and static accessibility markers. Network ownership
is reported separately from inferred hosting.

Whodis reads at most 1 MiB of the final homepage response. It does not execute JavaScript, fetch page
assets, crawl additional pages, calculate browser performance metrics, or run a generic port scan.

Third-party enrichment is off by default. Use --enrich otx,rpki,ct to request AlienVault OTX,
RPKI routing, and certificate-transparency observations; WHODIS_OTX_API_KEY is read from the
environment when present. Cloud/CDN range attribution is also opt-in and never auto-fetches while off.
Related domains are live-checked and labelled current, stale, or unknown.

Options:
  --enrich otx,rpki,ct               opt in to selected enrichment providers (repeatable/comma-separated)
  --cloud-ranges                     opt in to cloud/CDN range attribution
  --no-cloud-ranges                  disable a saved cloud-ranges preference for this run
  --related-limit <1-100>            maximum related observations (default: 25)
  --research-links <selection>       core, all, off, or comma-separated provider IDs
  --investigation-link <template>    optional custom HTTPS pivot containing {type} and {value}, or off
  --otx-endpoint <url>               override the OTX API base URL
  --rpki-endpoint <url>              override the RPKI enrichment endpoint
  --ct-endpoint <url>                override the certificate-transparency endpoint
  --timeout <duration>               complete investigation budget (default: 30s)

Example: whodis investigate example.com --dashboard
         whodis investigate example.com --research-links all
         whodis investigate example.com --enrich otx,rpki,ct --cloud-ranges --json
`)
	fmt.Fprintln(writer, "\nResearch link providers:")
	for _, provider := range whodis.AvailableInvestigationLinkProviders() {
		fmt.Fprintf(writer, "  %-13s %-4s %s (%s)\n", provider.ID, provider.Tier, provider.Purpose, strings.Join(provider.Targets, ", "))
	}
}

func printProtocolsUsage(writer io.Writer) {
	fmt.Fprint(writer, `Usage: whodis [rdap|whois|rwhois] [command] [target ...] [options]

Routing defaults to automatic selection. Put a protocol before the command to force it:
  whodis rdap example.com
  whodis whois inspect example.com --strict
  whodis rwhois get status 192.0.2.1 --server rwhois.example.net

--server requires an explicit protocol. RWhois always requires --server.
--strict disables fallback; --try-both allows fallback after any protocol error.
--refresh refreshes IANA RDAP service data and is available with automatic routing or rdap.
`)
}

func printFormatsUsage(writer io.Writer) {
	fmt.Fprint(writer, `Output shortcuts:
  --dashboard  organized terminal dashboard (default on a terminal)
  --tree       indented registration view
  --geekboys   retro terminal view
  --plain      portable text
  --json       JSON
  --yaml       YAML
  --csv        CSV with one row per target
  --ndjson     newline-delimited JSON with one report per line
  --markdown   Markdown
  --raw        unmodified source response; one ordinary lookup only

Use -f/--format or exactly one shortcut. Without one, Whodis infers a format from --output, WHODIS_FORMAT,
saved preferences, and whether output is a terminal.
`)
}

func printAdvancedUsage(writer io.Writer) {
	fmt.Fprint(writer, `Advanced options:
  -i, --input <file|->      add newline-delimited targets; - reads standard input
  -o, --output <file|->     write to a file; refuses to overwrite unless --force is used
  -f, --format <name>       dashboard, tree, geekboys, plain, json, yaml, csv, ndjson, markdown, or raw
  -j, --jobs <count>        batch concurrency, from 1 through 32
      --timeout <duration>  per-lookup timeout
      --color <mode>        auto, always, or never
      --details             expand notices in dashboard, tree, and geekboys views
      --summary             summarize notices in those views
      --resolver <URI>      repeatable DNS resolver selection
      --strategy <name>     first, all, fastest, random, or consensus
      --class <CLASS>       DNS query class
      --dnssec              request DNSSEC records through EDNS
      --no-dnssec           disable DNSSEC requests despite a saved default
      --bufsize <bytes>     EDNS UDP payload size
      --nsid                request EDNS NSID
      --ecs <prefix>        explicit EDNS Client Subnet (never automatic)
      --cookie <hex>        explicit EDNS cookie
      --padding <bytes>     EDNS padding
      --no-recursion        clear recursion desired
      --checking-disabled   set the DNSSEC checking-disabled bit
      --globalping          opt in to remote DNS probes (may consume Globalping quota)
      --from <location>     repeatable Globalping location
      --limit <count>       Globalping probe limit, 1-10
      --enrich otx,rpki,ct opt in to selected enrichment providers for investigate
      --cloud-ranges       opt in to cloud/CDN range attribution (default off)
      --no-cloud-ranges    disable a saved cloud-ranges preference
      --related-limit <n>  retain 1-100 related observations
      --research-links <selection>
                           core, all, off, or comma-separated provider IDs
      --investigation-link <template|off>
                           optional custom HTTPS pivot containing {type} and {value}
      --otx-endpoint <url> override the OTX API base URL
      --rpki-endpoint <url> override the RPKI enrichment endpoint
      --ct-endpoint <url>  override the certificate-transparency endpoint
      --server <endpoint>   explicit server, with rdap/whois/rwhois
      --strict              do not fall back to another registration protocol
      --try-both            fall back after any protocol error
      --refresh             refresh IANA RDAP service data
      --allow-private       allow derived referrals and diagnostic targets on private networks
      --allow-insecure-http allow automatic RDAP endpoints that use HTTP
      --save                save this passive result as a secret-free snapshot
      --label <name>        assign a unique label to a saved snapshot
      --resume <file>       resume an NDJSON run, skipping targets already completed
      --force               overwrite --output's existing file or evidence bundle
  -F, --fields <paths>      dot-path projections; numeric indexes and * wildcards are supported
      --why <finding-id>    print detailed evidence for one finding (exit 3 when absent)
      --bundle <dir|zip>    write report.json, raw evidence, and a SHA-256 manifest
      --redact              privacy-redact output and evidence bundles
      --schema 5|6          emit schema version 6 (default) or legacy-compatible 5
`)
}

func runHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}
	if len(args) != 1 {
		fmt.Fprintln(stderr, "whodis: help accepts one topic")
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "registration", "lookup":
		printRegistrationUsage(stdout)
	case "inspect":
		printTaskUsage(stdout, taskScan)
	case string(taskScan), string(taskAXFR), string(taskExpires), string(taskGet):
		printTaskUsage(stdout, cliTask(args[0]))
	case "dns":
		printDNSUsage(stdout)
	case "diagnose":
		printDiagnoseUsage(stdout)
	case "investigate":
		printInvestigateUsage(stdout)
	case "protocols":
		printProtocolsUsage(stdout)
	case "formats":
		printFormatsUsage(stdout)
	case "advanced":
		printAdvancedUsage(stdout)
	case "config":
		printConfigUsage(stdout)
	case "pivot":
		printPivotUsage(stdout)
	case "data":
		printDataUsage(stdout)
	case "explain":
		printExplainUsage(stdout)
	case "check":
		printCheckUsage(stdout)
	case "snapshot":
		printSnapshotUsage(stdout)
	case "diff":
		printDiffUsage(stdout)
	case "completion":
		fmt.Fprintln(stdout, "Usage: whodis completion bash|zsh|fish|powershell")
	default:
		if topic, ok := helpdocs.Find(args[0]); ok {
			fmt.Fprint(stdout, helpdocs.Terminal(topic))
			return 0
		}
		fmt.Fprintf(stderr, "whodis: unknown help topic %q\n", args[0])
		printUsage(stderr)
		return 2
	}
	return 0
}

func printRegistrationUsage(writer io.Writer) {
	fmt.Fprint(writer, `Usage: whodis [registration|rdap|whois|rwhois] <target> [<target> ...] [options]

Looks up domain, IP network, or ASN registration through automatically routed RDAP, WHOIS, or RWhois.
Use --server only with an explicit protocol. --strict disables fallback; --try-both widens it.

Example: whodis example.com
         whodis AS15169 --json
         whodis whois example.net --strict
`)
}
