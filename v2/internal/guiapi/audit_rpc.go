package guiapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Alex9001/whodis/v2"
	"github.com/Alex9001/whodis/v2/audit"
	"gopkg.in/yaml.v3"
)

const maximumSnapshotImportBytes = 16 << 20

type snapshotSaveParams struct {
	Token string `json:"token"`
	Label string `json:"label,omitempty"`
}

type snapshotReferenceParams struct {
	Reference string `json:"reference"`
}

type snapshotImportParams struct {
	Content string `json:"content,omitempty"`
	Path    string `json:"path,omitempty"`
	Label   string `json:"label,omitempty"`
}

type snapshotWriteResult struct {
	ID       string         `json:"id"`
	Path     string         `json:"path"`
	Metadata audit.Metadata `json:"metadata"`
}

type snapshotExportResult struct {
	ID       string `json:"id"`
	Content  string `json:"content"`
	Filename string `json:"filename"`
}

type diffRunParams struct {
	Before               string `json:"before"`
	After                string `json:"after,omitempty"`
	Live                 bool   `json:"live,omitempty"`
	AllowCustomEndpoints bool   `json:"allow_custom_endpoints,omitempty"`
	IncludeTTL           bool   `json:"include_ttl,omitempty"`
}

type checkRunParams struct {
	Token      string         `json:"token,omitempty"`
	Snapshot   string         `json:"snapshot,omitempty"`
	Against    string         `json:"against,omitempty"`
	Scrutiny   audit.Scrutiny `json:"scrutiny,omitempty"`
	PolicyYAML string         `json:"policy_yaml,omitempty"`
}

// SetSnapshotDir configures the local snapshot directory used by snapshot,
// diff, and check RPCs. An empty directory uses audit's platform default.
func (server *Server) SetSnapshotDir(directory string) {
	server.stateMutex.Lock()
	server.snapshotDir = strings.TrimSpace(directory)
	server.stateMutex.Unlock()
}

func (server *Server) snapshotStore() (*audit.FileStore, error) {
	server.stateMutex.Lock()
	directory := server.snapshotDir
	server.stateMutex.Unlock()
	return audit.NewFileStore(directory)
}

func (server *Server) handleAuditRPC(rpcRequest request) {
	store, err := server.snapshotStore()
	if err != nil {
		server.writeError(rpcRequest.ID, -32000, err.Error(), nil)
		return
	}
	switch rpcRequest.Method {
	case "snapshot.list":
		server.handleSnapshotList(rpcRequest.ID, store)
	case "snapshot.save":
		server.handleSnapshotSave(rpcRequest.ID, rpcRequest.Params, store)
	case "snapshot.show":
		server.handleSnapshotShow(rpcRequest.ID, rpcRequest.Params, store)
	case "snapshot.remove":
		server.handleSnapshotRemove(rpcRequest.ID, rpcRequest.Params, store)
	case "snapshot.export":
		server.handleSnapshotExport(rpcRequest.ID, rpcRequest.Params, store)
	case "snapshot.import":
		server.handleSnapshotImport(rpcRequest.ID, rpcRequest.Params, store)
	case "diff.run":
		server.handleDiffRun(rpcRequest.ID, rpcRequest.Params, store)
	case "check.run":
		server.handleCheckRun(rpcRequest.ID, rpcRequest.Params, store)
	default:
		server.writeError(rpcRequest.ID, -32601, "method not found", nil)
	}
}

func (server *Server) handleSnapshotList(id json.RawMessage, store *audit.FileStore) {
	items, err := store.List()
	if err != nil {
		server.writeError(id, -32000, err.Error(), nil)
		return
	}
	if items == nil {
		items = []audit.Metadata{}
	}
	server.writeResult(id, map[string]any{"snapshots": items})
}

func (server *Server) handleSnapshotSave(id json.RawMessage, payload json.RawMessage, store *audit.FileStore) {
	var params snapshotSaveParams
	if err := decodeParams(payload, &params); err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	stored, ok := server.loadResult(params.Token)
	if !ok || stored.reportBatch == nil {
		server.writeError(id, -32602, "unknown or expired result token", nil)
		return
	}
	if len(stored.requests) == 0 || len(stored.requests) != len(stored.reportBatch.Reports) {
		server.writeError(id, -32602, "stored result does not retain replayable requests", nil)
		return
	}
	snapshot, err := audit.NewSnapshot(stored.requests, *stored.reportBatch, audit.GeneratorInfo{Name: "whodis-gui-engine", Version: server.version}, params.Label)
	if err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	server.putSnapshotResult(id, snapshot, store)
}

func (server *Server) putSnapshotResult(id json.RawMessage, snapshot audit.Snapshot, store *audit.FileStore) {
	path, err := store.Put(snapshot)
	if err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	server.writeResult(id, snapshotWriteResult{ID: snapshot.ID, Path: path, Metadata: guiSnapshotMetadata(snapshot, path)})
}

func guiSnapshotMetadata(snapshot audit.Snapshot, path string) audit.Metadata {
	metadata := audit.Metadata{ID: snapshot.ID, Label: snapshot.Label, CreatedAt: snapshot.CreatedAt, Path: path}
	for _, report := range snapshot.Batch.Reports {
		if !slices.Contains(metadata.Targets, report.Subject.Canonical) {
			metadata.Targets = append(metadata.Targets, report.Subject.Canonical)
		}
		if !slices.Contains(metadata.Operations, report.Operation) {
			metadata.Operations = append(metadata.Operations, report.Operation)
		}
	}
	return metadata
}

func (server *Server) handleSnapshotShow(id json.RawMessage, payload json.RawMessage, store *audit.FileStore) {
	var params snapshotReferenceParams
	if err := decodeParams(payload, &params); err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	snapshot, err := store.Get(params.Reference)
	if err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	server.writeResult(id, snapshot)
}

func (server *Server) handleSnapshotRemove(id json.RawMessage, payload json.RawMessage, store *audit.FileStore) {
	var params snapshotReferenceParams
	if err := decodeParams(payload, &params); err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	if err := store.Remove(params.Reference); err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	server.writeResult(id, map[string]bool{"removed": true})
}

func (server *Server) handleSnapshotExport(id json.RawMessage, payload json.RawMessage, store *audit.FileStore) {
	var params snapshotReferenceParams
	if err := decodeParams(payload, &params); err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	snapshot, err := store.Get(params.Reference)
	if err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	encoded, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		server.writeError(id, -32000, err.Error(), nil)
		return
	}
	server.writeResult(id, snapshotExportResult{ID: snapshot.ID, Content: string(append(encoded, '\n')), Filename: snapshot.ID + ".whodis.json"})
}

func (server *Server) handleSnapshotImport(id json.RawMessage, payload json.RawMessage, store *audit.FileStore) {
	var params snapshotImportParams
	if err := decodeParams(payload, &params); err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	snapshot, err := decodeSnapshotImport(params)
	if err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	if strings.TrimSpace(params.Label) != "" {
		snapshot.Label = strings.TrimSpace(params.Label)
	}
	server.putSnapshotResult(id, snapshot.Sanitized(), store)
}

func decodeSnapshotImport(params snapshotImportParams) (audit.Snapshot, error) {
	hasContent := strings.TrimSpace(params.Content) != ""
	hasPath := strings.TrimSpace(params.Path) != ""
	if hasContent == hasPath {
		return audit.Snapshot{}, fmt.Errorf("exactly one of content or path is required")
	}
	if hasPath {
		return audit.ReadSnapshotFile(strings.TrimSpace(params.Path))
	}
	if len(params.Content) > maximumSnapshotImportBytes {
		return audit.Snapshot{}, fmt.Errorf("snapshot content exceeds %d bytes", maximumSnapshotImportBytes)
	}
	var snapshot audit.Snapshot
	decoder := json.NewDecoder(strings.NewReader(params.Content))
	if err := decoder.Decode(&snapshot); err != nil {
		return audit.Snapshot{}, fmt.Errorf("could not parse snapshot content: %w", err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return audit.Snapshot{}, fmt.Errorf("snapshot content must contain exactly one JSON document")
	}
	return snapshot, nil
}

func (server *Server) handleDiffRun(id json.RawMessage, payload json.RawMessage, store *audit.FileStore) {
	var params diffRunParams
	if err := decodeParams(payload, &params); err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	if strings.TrimSpace(params.Before) == "" || (!params.Live && strings.TrimSpace(params.After) == "") || (params.Live && strings.TrimSpace(params.After) != "") || (params.AllowCustomEndpoints && !params.Live) {
		server.writeError(id, -32602, "diff.run requires before and after snapshots, or before with live replay", nil)
		return
	}
	before, err := store.Get(params.Before)
	if err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	if params.Live {
		server.startCancelable(id, func(ctx context.Context) {
			after, err := server.replaySnapshot(ctx, before, params.AllowCustomEndpoints)
			if ctx.Err() != nil {
				server.writeLookupError(id, ctx.Err())
				return
			}
			if err != nil {
				server.writeError(id, -32602, err.Error(), nil)
				return
			}
			server.writeDiff(id, before, after, params.IncludeTTL)
		})
		return
	}
	after, err := store.Get(params.After)
	if err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	server.writeDiff(id, before, after, params.IncludeTTL)
}

func (server *Server) writeDiff(id json.RawMessage, before, after audit.Snapshot, includeTTL bool) {
	changes, err := audit.Diff(before, after, audit.DiffOptions{IncludeTTL: includeTTL})
	if err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	server.writeResult(id, changes)
}

func (server *Server) replaySnapshot(ctx context.Context, before audit.Snapshot, allowCustomEndpoints bool) (audit.Snapshot, error) {
	requests, err := before.RequestsForReplayWithOptions(audit.ReplayOptions{AllowCustomEndpoints: allowCustomEndpoints})
	if err != nil {
		return audit.Snapshot{}, err
	}
	runner, err := server.engineForPolicy(nil)
	if err != nil {
		return audit.Snapshot{}, err
	}
	batch, err := runner.RunBatch(ctx, whodis.BatchRequest{Requests: requests, Workers: 4})
	if err != nil {
		return audit.Snapshot{}, err
	}
	return audit.NewSnapshot(requests, batch, audit.GeneratorInfo{Name: "whodis-gui-engine", Version: server.version}, "")
}

func (server *Server) handleCheckRun(id json.RawMessage, payload json.RawMessage, store *audit.FileStore) {
	var params checkRunParams
	if err := decodeParams(payload, &params); err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	if len(params.PolicyYAML) > 2<<20 {
		server.writeError(id, -32602, "policy_yaml exceeds 2 MiB", nil)
		return
	}
	batch, current, err := server.checkInput(params, store)
	if err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	changes, err := server.checkChanges(params.Against, current, store)
	if err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	policy, err := decodeCheckPolicy(params.PolicyYAML)
	if err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	report, err := audit.Evaluate(batch, changes, audit.EvaluateOptions{Scrutiny: params.Scrutiny, Policy: policy})
	if err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	server.writeResult(id, report)
}

func (server *Server) checkInput(params checkRunParams, store *audit.FileStore) (whodis.BatchReport, *audit.Snapshot, error) {
	hasToken := strings.TrimSpace(params.Token) != ""
	hasSnapshot := strings.TrimSpace(params.Snapshot) != ""
	if hasToken == hasSnapshot {
		return whodis.BatchReport{}, nil, fmt.Errorf("exactly one of token or snapshot is required")
	}
	if hasSnapshot {
		snapshot, err := store.Get(params.Snapshot)
		if err != nil {
			return whodis.BatchReport{}, nil, err
		}
		return snapshot.Batch, &snapshot, nil
	}
	stored, ok := server.loadResult(params.Token)
	if !ok || stored.reportBatch == nil {
		return whodis.BatchReport{}, nil, fmt.Errorf("unknown or expired result token")
	}
	if params.Against == "" {
		return *stored.reportBatch, nil, nil
	}
	if len(stored.requests) == 0 || len(stored.requests) != len(stored.reportBatch.Reports) {
		return whodis.BatchReport{}, nil, fmt.Errorf("stored result does not retain replayable requests")
	}
	snapshot, err := audit.NewSnapshot(stored.requests, *stored.reportBatch, audit.GeneratorInfo{Name: "whodis-gui-engine", Version: server.version}, "")
	if err != nil {
		return whodis.BatchReport{}, nil, err
	}
	return *stored.reportBatch, &snapshot, nil
}

func (server *Server) checkChanges(against string, current *audit.Snapshot, store *audit.FileStore) (*audit.ChangeSet, error) {
	if strings.TrimSpace(against) == "" {
		return nil, nil
	}
	if current == nil {
		return nil, fmt.Errorf("against requires a snapshot-backed current result")
	}
	baseline, err := store.Get(against)
	if err != nil {
		return nil, err
	}
	changes, err := audit.Diff(baseline, *current, audit.DiffOptions{})
	if err != nil {
		return nil, err
	}
	return &changes, nil
}

func decodeCheckPolicy(payload string) (*audit.Policy, error) {
	if strings.TrimSpace(payload) == "" {
		return nil, nil
	}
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
	decoder := yaml.NewDecoder(bytes.NewReader([]byte(payload)))
	decoder.KnownFields(true)
	if err := decoder.Decode(&raw); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(yaml.Node)); err != io.EOF {
		return nil, fmt.Errorf("expected exactly one policy document")
	}
	policy := &audit.Policy{SchemaVersion: raw.SchemaVersion, Name: raw.Name}
	for _, rule := range raw.Rules {
		config, err := json.Marshal(rule.Config)
		if err != nil {
			return nil, err
		}
		policy.Rules = append(policy.Rules, audit.Rule{ID: rule.ID, Type: rule.Type, Severity: rule.Severity, Config: config})
	}
	if err := audit.ValidatePolicy(*policy); err != nil {
		return nil, err
	}
	return policy, nil
}
