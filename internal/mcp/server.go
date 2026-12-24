package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/topology"
	"github.com/Link2theWorld/kyuu/internal/traps"
	"github.com/Link2theWorld/kyuu/internal/ui"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

// Tool names exposed by KYUU's read-only MCP server.
// Zero write, mutation, approval, trap-deployment, or active-scan tools exist.
const (
	ToolListFindings      = "kyuu_list_findings"
	ToolGetFinding        = "kyuu_get_finding"
	ToolZeroTrustScore    = "kyuu_zero_trust_score"
	ToolTrapStatus        = "kyuu_trap_status"
	ToolReconDigest       = "kyuu_recon_digest"
	ToolEgressSummary     = "kyuu_egress_summary"
	ToolAsk               = "kyuu_ask"
	ToolEnforcementStatus = "kyuu_enforcement_status"
	ToolAutoDefenseStatus = "kyuu_auto_defense_status"
	ToolAssetGraph        = "kyuu_asset_graph"
)

// ReadOnlyStore defines the narrow compile-time read-only storage boundary for KYUU's MCP server.
// It exposes ZERO write, upsert, lifecycle-transition, approval, trap-issue, or active-scan methods.
type ReadOnlyStore interface {
	GetFinding(ctx context.Context, idOrShortID string) (*core.Finding, error)
	ListFindings(ctx context.Context, filter store.FindingFilter) ([]core.Finding, error)
	ListFacts(ctx context.Context, targetID, kind string) ([]core.Fact, error)
	ListTraps(ctx context.Context, tier core.TrapTier, activeOnly bool) ([]core.IssuedTrap, error)
	ListTrapEvents(ctx context.Context, filter store.TrapEventFilter) ([]core.TrapTriggerEvent, error)
	Coverage(ctx context.Context) (core.Coverage, error)
}

// ReadOnlyEnforcementStore is an optional narrow read-only interface for inspecting enforcement records
// and kill-switch state without exposing any write, approve, rollback, or state-mutation methods.
type ReadOnlyEnforcementStore interface {
	ListEnforcementRecords(ctx context.Context, f core.EnforcementFilter) ([]core.EnforcementRecord, error)
	EnforcementState(ctx context.Context, key string) (string, error)
}

// Compile-time check that *store.Store satisfies ReadOnlyStore, ReadOnlyEnforcementStore, and RedactionMapSaver.
var (
	_ ReadOnlyStore            = (*store.Store)(nil)
	_ ReadOnlyEnforcementStore = (*store.Store)(nil)
	_ RedactionMapSaver        = (*store.Store)(nil)
)

// ZeroTrustEvaluator computes a 6-law ZeroTrustScore over read-only facts and findings.
type ZeroTrustEvaluator func(ctx context.Context, facts []core.Fact, findings []core.Finding) core.ZeroTrustScore

// Config configures the read-only MCP Server.
type Config struct {
	// ReadDB is the required narrow read-only data provider.
	ReadDB ReadOnlyStore

	// MapSaver optionally persists encrypted placeholder mappings when Vault is also provided.
	MapSaver RedactionMapSaver

	// Vault optionally encrypts semantic placeholder mappings stored via MapSaver.
	Vault *security.Vault

	// RedactionMapTTL controls how long encrypted placeholder maps remain valid (defaults to 24h).
	RedactionMapTTL time.Duration

	// AskEngine optionally handles kyuu_ask queries; when nil, a deterministic --no-llm AskEngine is built over ReadDB.
	AskEngine *llm.AskEngine

	// ZeroTrustEval optionally overrides the default Zero Trust evaluator (e.g. for v0.3 6-law ztv2).
	ZeroTrustEval ZeroTrustEvaluator

	// BearerToken optionally requires Authorization: Bearer <token> on local HTTP POST /mcp requests.
	BearerToken string

	// Clock optionally supplies the current UTC time for deterministic unit tests.
	Clock func() time.Time

	// SessionID optionally sets a deterministic session identifier for encrypted redaction map storage.
	SessionID string

	// AutoDefensePolicy optionally provides a read-only snapshot of configured auto-defense policy for kyuu_auto_defense_status.
	AutoDefensePolicy *core.AutoDefenseConfig

	// EnforcementConfig optionally provides a read-only snapshot of configured enforcement posture for kyuu_enforcement_status.
	EnforcementConfig *core.EnforcementConfig
}

// Server implements KYUU's strictly read-only Model Context Protocol (MCP) JSON-RPC 2.0 server.
type Server struct {
	cfg         Config
	askEngine   *llm.AskEngine
	redactor    *llm.Redactor
	sessionID   string
	initialized atomic.Bool
}

// NewServer constructs a read-only MCP Server over cfg.ReadDB.
func NewServer(cfg Config) (*Server, error) {
	if cfg.ReadDB == nil {
		return nil, errors.New("mcp: ReadDB (ReadOnlyStore) is required")
	}
	ask := cfg.AskEngine
	if ask == nil {
		ask = llm.NewAskEngine(llm.AskConfig{
			LLM:    core.LLMConfig{Provider: "none", NoLLM: true},
			ReadDB: cfg.ReadDB,
			Vault:  cfg.Vault,
		})
	}
	sessID := strings.TrimSpace(cfg.SessionID)
	if sessID == "" {
		sessID = generateSessionID()
	}
	return &Server{
		cfg:       cfg,
		askEngine: ask,
		redactor:  llm.NewRedactor(),
		sessionID: sessID,
	}, nil
}

func generateSessionID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("mcp_%d", time.Now().UTC().UnixNano())
	}
	return "mcp_" + hex.EncodeToString(b[:])
}

func (s *Server) nowUTC() time.Time {
	if s.cfg.Clock != nil {
		t := s.cfg.Clock()
		if !t.IsZero() {
			return t.UTC()
		}
	}
	return time.Now().UTC()
}

// SessionID returns the server's redaction map session ID.
func (s *Server) SessionID() string {
	return s.sessionID
}

// RedactorMapping returns a copy of the session's current placeholder -> original mapping.
func (s *Server) RedactorMapping() map[string]string {
	return s.redactor.Mapping()
}

// ToolDefinitions returns the complete catalog of read-only MCP tools exposed by KYUU.
func ToolDefinitions() []ToolDefinition {
	roAnnot := func(title string) ToolAnnotations {
		return ToolAnnotations{
			Title:           title,
			ReadOnlyHint:    true,
			DestructiveHint: false,
			IdempotentHint:  true,
			OpenWorldHint:   false,
		}
	}

	return []ToolDefinition{
		{
			Name:        ToolListFindings,
			Description: "List security findings in deterministic priority order with semantic placeholder redaction.",
			Annotations: roAnnot("List findings"),
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"module":        map[string]any{"type": "string", "description": "Filter by KYUU module name"},
					"severity":      map[string]any{"type": "string", "description": "Filter by risk level (INTRUSION, CRITICAL, HIGH, MEDIUM, LOW)"},
					"status":        map[string]any{"type": "string", "description": "Filter by lifecycle status (new, notified, ticketed, fixed, regressed, accepted, allowlisted, active)"},
					"host":          map[string]any{"type": "string", "description": "Filter by host or HOST_XX placeholder"},
					"reachability":  map[string]any{"type": "string", "description": "Filter by reachability level (public_verified, public_inferred, public, internal_only, local_only, installed_not_running)"},
					"top_push_only": map[string]any{"type": "boolean", "description": "Return only Top 5 push findings plus uncapped KEV public findings"},
					"limit":         map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum number of findings to return (default 50)"},
				},
			},
		},
		{
			Name:        ToolGetFinding,
			Description: "Retrieve a single security finding by 8-char short ID or 64-char fingerprint with semantic placeholder redaction.",
			Annotations: roAnnot("Get finding"),
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"id"},
				"properties": map[string]any{
					"id": map[string]any{"type": "string", "description": "Short 8-character finding ID or full 64-character fingerprint"},
				},
			},
		},
		{
			Name:        ToolZeroTrustScore,
			Description: "Return the 6-law Zero Trust breakdown paired with Score/100 and Assessed/6 coverage.",
			Annotations: roAnnot("Zero Trust score"),
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"host": map[string]any{"type": "string", "description": "Optional host or HOST_XX placeholder to scope evaluation"},
				},
			},
		},
		{
			Name:        ToolTrapStatus,
			Description: "List active canary decoys with defanged URLs and recent sanitized trigger summaries.",
			Annotations: roAnnot("Canary trap status"),
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"tier":         map[string]any{"type": "string", "description": "Optional tier filter: internal or external"},
					"active_only":  map[string]any{"type": "boolean", "description": "Include only active decoys (default true)"},
					"recent_limit": map[string]any{"type": "integer", "minimum": 0, "maximum": 100, "description": "Maximum recent trigger summaries to include (default 20)"},
				},
			},
		},
		{
			Name:        ToolReconDigest,
			Description: "Return daily external decoy reconnaissance ASN statistics, hit counts, top paths, and 7-day delta.",
			Annotations: roAnnot("External recon digest"),
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"window_hours": map[string]any{"type": "integer", "minimum": 1, "maximum": 168, "description": "Aggregation window in hours ending now (default 24)"},
				},
			},
		},
		{
			Name:        ToolEgressSummary,
			Description: "Summarize host outbound firewall policies and anomalous egress findings.",
			Annotations: roAnnot("Egress audit summary"),
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"host": map[string]any{"type": "string", "description": "Optional host or HOST_XX placeholder"},
				},
			},
		},
		{
			Name:        ToolAsk,
			Description: "Run a read-only natural-language search across findings and facts via AskEngine.",
			Annotations: roAnnot("Ask read-only query"),
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"query"},
				"properties": map[string]any{
					"query": map[string]any{"type": "string", "description": "Natural-language read-only query"},
				},
			},
		},
		{
			Name:        ToolEnforcementStatus,
			Description: "Inspect read-only enforcement mode, kill-switch posture, and redacted WAF and firewall actions.",
			Annotations: roAnnot("Enforcement status"),
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"status": map[string]any{"type": "string", "description": "Optional status filter: all, active, pending, rolled_back, rejected, or expired"},
					"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum number of actions to return (default 50)"},
				},
			},
		},
		{
			Name:        ToolAutoDefenseStatus,
			Description: "Inspect read-only autonomous anomaly defense policy posture, watcher counts, and recent redacted actions.",
			Annotations: roAnnot("Auto-defense status"),
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"recent_limit": map[string]any{"type": "integer", "minimum": 0, "maximum": 50, "description": "Maximum recent autonomous actions to include (default 20)"},
				},
			},
		},
		{
			Name:        ToolAssetGraph,
			Description: "Build the redacted multi-layer asset and threat topology graph across edge CDN, domains, hosts, ports, AI services, traps, and mitigations.",
			Annotations: roAnnot("Asset topology graph"),
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"host":              map[string]any{"type": "string", "description": "Optional host or HOST_XX placeholder to scope the graph"},
					"kind":              map[string]any{"type": "string", "description": "Optional node kind filter (edge_cdn, domain, host, port_service, proxy_route, container, ai_service, ad_domain, canary_trap, attacker_ip)"},
					"include_mitigated": map[string]any{"type": "boolean", "description": "Include mitigated attacker and enforcement overlay nodes (default true)"},
				},
			},
		},
	}
}

// HandleJSONRPC processes a raw JSON-RPC 2.0 request (single object or batch array) and returns the serialized JSON-RPC response.
// Returns (nil, nil) when the input consists solely of JSON-RPC notifications.
func (s *Server) HandleJSONRPC(ctx context.Context, raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return marshalCompactJSON(newErrorResponse(json.RawMessage("null"), CodeInvalidRequest, "Empty JSON-RPC payload"))
	}

	if trimmed[0] == '[' {
		var batch []json.RawMessage
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			return marshalCompactJSON(newErrorResponse(json.RawMessage("null"), CodeParseError, "Invalid JSON payload"))
		}
		if len(batch) == 0 {
			return marshalCompactJSON(newErrorResponse(json.RawMessage("null"), CodeInvalidRequest, "Empty JSON-RPC batch"))
		}
		responses := make([]RPCResponse, 0, len(batch))
		for _, item := range batch {
			resp, hasResp := s.handleSingleMessage(ctx, item)
			if hasResp {
				responses = append(responses, resp)
			}
		}
		if len(responses) == 0 {
			return nil, nil
		}
		return marshalCompactJSON(responses)
	}

	resp, hasResp := s.handleSingleMessage(ctx, trimmed)
	if !hasResp {
		return nil, nil
	}
	return marshalCompactJSON(resp)
}

func (s *Server) handleSingleMessage(ctx context.Context, raw []byte) (RPCResponse, bool) {
	var req RPCRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return newErrorResponse(json.RawMessage("null"), CodeParseError, "Invalid JSON payload"), true
	}

	if req.JSONRPC != JSONRPCVersion || strings.TrimSpace(req.Method) == "" {
		id := json.RawMessage("null")
		if req.ID != nil {
			id = *req.ID
		}
		return newErrorResponse(id, CodeInvalidRequest, "Invalid JSON-RPC 2.0 request"), true
	}

	// Validate ID type when present (JSON-RPC 2.0 allows string, number, or null; objects/arrays are invalid).
	if req.ID != nil {
		idTrim := bytes.TrimSpace(*req.ID)
		if len(idTrim) == 0 || idTrim[0] == '{' || idTrim[0] == '[' {
			return newErrorResponse(json.RawMessage("null"), CodeInvalidRequest, "Invalid JSON-RPC request id"), true
		}
	}

	switch req.Method {
	case "notifications/initialized", "initialized", "notifications/cancelled":
		if req.Method == "notifications/initialized" || req.Method == "initialized" {
			s.initialized.Store(true)
		}
		if req.IsNotification() {
			return RPCResponse{}, false
		}
		return newResultResponse(*req.ID, map[string]any{}), true

	case "initialize":
		if req.IsNotification() {
			return RPCResponse{}, false
		}
		res, rpcErr := s.handleInitialize(req.Params)
		if rpcErr != nil {
			return RPCResponse{JSONRPC: JSONRPCVersion, ID: *req.ID, Error: rpcErr}, true
		}
		s.initialized.Store(true)
		return newResultResponse(*req.ID, res), true

	case "ping":
		if req.IsNotification() {
			return RPCResponse{}, false
		}
		return newResultResponse(*req.ID, map[string]any{}), true

	case "tools/list":
		if req.IsNotification() {
			return RPCResponse{}, false
		}
		return newResultResponse(*req.ID, ListToolsResult{Tools: ToolDefinitions()}), true

	case "tools/call":
		if req.IsNotification() {
			return RPCResponse{}, false
		}
		res, rpcErr := s.handleToolsCall(ctx, req.Params)
		if rpcErr != nil {
			return RPCResponse{JSONRPC: JSONRPCVersion, ID: *req.ID, Error: rpcErr}, true
		}
		return newResultResponse(*req.ID, res), true

	case "resources/list":
		if req.IsNotification() {
			return RPCResponse{}, false
		}
		return newResultResponse(*req.ID, map[string]any{"resources": []any{}}), true

	case "prompts/list":
		if req.IsNotification() {
			return RPCResponse{}, false
		}
		return newResultResponse(*req.ID, map[string]any{"prompts": []any{}}), true

	default:
		if req.IsNotification() {
			return RPCResponse{}, false
		}
		return newErrorResponse(*req.ID, CodeMethodNotFound, fmt.Sprintf("Method %q not found (read-only MCP server)", req.Method)), true
	}
}

func newResultResponse(id json.RawMessage, result any) RPCResponse {
	return RPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Result:  result,
	}
}

func newErrorResponse(id json.RawMessage, code int, msg string) RPCResponse {
	return RPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: ui.SanitizeCopy(msg),
		},
	}
}

func (s *Server) handleInitialize(rawParams json.RawMessage) (InitializeResult, *RPCError) {
	var params InitializeParams
	if len(bytes.TrimSpace(rawParams)) > 0 && string(bytes.TrimSpace(rawParams)) != "null" {
		if err := json.Unmarshal(rawParams, &params); err != nil {
			return InitializeResult{}, &RPCError{
				Code:    CodeInvalidParams,
				Message: "Invalid initialize parameters",
			}
		}
	}

	proto := DefaultProtocolVersion
	requested := strings.TrimSpace(params.ProtocolVersion)
	if supportedProtocolVersions[requested] {
		proto = requested
	}

	return InitializeResult{
		ProtocolVersion: proto,
		Capabilities: ServerCapabilities{
			Tools: &ToolsCapability{ListChanged: false},
		},
		ServerInfo: ImplementationInfo{
			Name:    ServerName,
			Version: ServerVersion,
		},
		Instructions: "KYUU read-only security query server. Outputs apply semantic placeholder redaction and secret stripping. Write actions are not available. The coverage field lists what the last audit did not check.",
	}, nil
}

func (s *Server) handleToolsCall(ctx context.Context, rawParams json.RawMessage) (CallToolResult, *RPCError) {
	if len(bytes.TrimSpace(rawParams)) == 0 || string(bytes.TrimSpace(rawParams)) == "null" {
		return CallToolResult{}, &RPCError{
			Code:    CodeInvalidParams,
			Message: "Missing tools/call parameters",
		}
	}

	var call CallToolParams
	if err := decodeStrictParams(rawParams, &call); err != nil {
		return CallToolResult{}, &RPCError{
			Code:    CodeInvalidParams,
			Message: "Invalid tools/call parameters",
		}
	}

	name := strings.TrimSpace(call.Name)
	switch name {
	case ToolListFindings:
		return s.callListFindings(ctx, call.Arguments)
	case ToolGetFinding:
		return s.callGetFinding(ctx, call.Arguments)
	case ToolZeroTrustScore:
		return s.callZeroTrustScore(ctx, call.Arguments)
	case ToolTrapStatus:
		return s.callTrapStatus(ctx, call.Arguments)
	case ToolReconDigest:
		return s.callReconDigest(ctx, call.Arguments)
	case ToolEgressSummary:
		return s.callEgressSummary(ctx, call.Arguments)
	case ToolAsk:
		return s.callAsk(ctx, call.Arguments)
	case ToolEnforcementStatus:
		return s.callEnforcementStatus(ctx, call.Arguments)
	case ToolAutoDefenseStatus:
		return s.callAutoDefenseStatus(ctx, call.Arguments)
	case ToolAssetGraph:
		return s.callAssetGraph(ctx, call.Arguments)
	default:
		return CallToolResult{}, &RPCError{
			Code:    CodeInvalidParams,
			Message: fmt.Sprintf("Tool %q is not available; KYUU MCP server is strictly read-only", ui.SanitizeCopy(core.SanitizeUntrustedText(name, 64))),
		}
	}
}

func decodeStrictParams(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing JSON tokens")
	}
	return nil
}

func (s *Server) toolErrorResult(ctx context.Context, msg string) (CallToolResult, *RPCError) {
	safeMsg := ui.SanitizeCopy(s.redactor.RedactText(llm.SanitizeAttackerPayload(msg, 240)))
	text, err := s.finalizeToolPayload(ctx, map[string]any{
		"error": safeMsg,
	})
	if err != nil {
		return CallToolResult{}, &RPCError{Code: CodeInternalError, Message: "Output redaction check failed"}
	}
	return CallToolResult{
		Content: []ToolContent{{Type: "text", Text: text}},
		IsError: true,
	}, nil
}

// coverage returns what the stored results behind an answer miss. A non-empty host narrows it to that host.
func (s *Server) coverage(ctx context.Context, host string) (core.Coverage, error) {
	cov, err := s.cfg.ReadDB.Coverage(ctx)
	if err != nil || host == "" {
		return cov, err
	}
	facts, err := s.cfg.ReadDB.ListFacts(ctx, host, "")
	return cov.ForHosts([]string{host}, func(string) bool { return len(facts) > 0 }), err
}

func (s *Server) toolSuccessResult(ctx context.Context, payload map[string]any) (CallToolResult, *RPCError) {
	text, err := s.finalizeToolPayload(ctx, payload)
	if err != nil {
		return CallToolResult{}, &RPCError{Code: CodeInternalError, Message: "Output redaction check failed"}
	}
	return CallToolResult{
		Content: []ToolContent{{Type: "text", Text: text}},
		IsError: false,
	}, nil
}

type listFindingsArgs struct {
	Module       string `json:"module,omitempty"`
	Severity     string `json:"severity,omitempty"`
	Status       string `json:"status,omitempty"`
	Host         string `json:"host,omitempty"`
	Reachability string `json:"reachability,omitempty"`
	TopPushOnly  bool   `json:"top_push_only,omitempty"`
	Limit        int    `json:"limit,omitempty"`
}

func (s *Server) callListFindings(ctx context.Context, rawArgs json.RawMessage) (CallToolResult, *RPCError) {
	var args listFindingsArgs
	if err := decodeStrictParams(rawArgs, &args); err != nil {
		return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "Invalid arguments for kyuu_list_findings"}
	}

	limit := args.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	all, err := s.cfg.ReadDB.ListFindings(ctx, store.FindingFilter{})
	if err != nil {
		return s.toolErrorResult(ctx, "Failed to query findings")
	}

	resolvedHost := strings.TrimSpace(s.redactor.Restore(strings.TrimSpace(args.Host)))
	modFilter := strings.ToLower(strings.TrimSpace(args.Module))
	sevFilter := strings.ToUpper(strings.TrimSpace(args.Severity))
	statusFilter := strings.ToLower(strings.TrimSpace(args.Status))
	reachFilter := strings.ToLower(strings.TrimSpace(args.Reachability))

	filtered := make([]core.Finding, 0, len(all))
	for _, f := range all {
		if modFilter != "" && !strings.Contains(strings.ToLower(f.Module), modFilter) {
			continue
		}
		if sevFilter != "" && !strings.EqualFold(string(f.Severity), sevFilter) {
			continue
		}
		if statusFilter != "" {
			if statusFilter == "active" {
				if f.Status != "" && !f.Status.IsActive() {
					continue
				}
			} else if !strings.EqualFold(string(f.Status), statusFilter) {
				continue
			}
		}
		if resolvedHost != "" {
			if !strings.EqualFold(f.Asset.Host, resolvedHost) && !strings.Contains(strings.ToLower(f.Asset.ID), strings.ToLower(resolvedHost)) {
				continue
			}
		}
		if reachFilter != "" {
			if reachFilter == "public" {
				if !f.Reachability.IsPublic() {
					continue
				}
			} else if !strings.EqualFold(string(f.Reachability.Level), reachFilter) {
				continue
			}
		}
		filtered = append(filtered, f)
	}

	var selected []core.Finding
	if args.TopPushOnly {
		selected = core.SelectTopPushFindings(filtered)
	} else {
		selected = core.RankFindings(filtered)
	}

	totalMatched := len(selected)
	if !args.TopPushOnly && len(selected) > limit {
		selected = selected[:limit]
	}

	views := make([]MCPFindingView, 0, len(selected))
	for _, f := range selected {
		views = append(views, redactFindingForMCP(s.redactor, f))
	}
	cov, err := s.coverage(ctx, resolvedHost)
	if err != nil {
		return s.toolErrorResult(ctx, "Failed to query audit coverage")
	}

	return s.toolSuccessResult(ctx, map[string]any{
		"total_matched": totalMatched,
		"returned":      len(views),
		"top_push_only": args.TopPushOnly,
		"findings":      views,
		"coverage":      redactCoverageForMCP(s.redactor, cov),
	})
}

type getFindingArgs struct {
	ID string `json:"id"`
}

func (s *Server) callGetFinding(ctx context.Context, rawArgs json.RawMessage) (CallToolResult, *RPCError) {
	var args getFindingArgs
	if err := decodeStrictParams(rawArgs, &args); err != nil {
		return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "Invalid arguments for kyuu_get_finding"}
	}
	lookup := strings.TrimSpace(args.ID)
	if lookup == "" {
		return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "Parameter id is required"}
	}

	f, err := s.cfg.ReadDB.GetFinding(ctx, lookup)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return s.toolErrorResult(ctx, "Finding not found")
		}
		if errors.Is(err, store.ErrAmbiguousShortID) {
			return s.toolErrorResult(ctx, "Ambiguous short finding ID prefix")
		}
		return s.toolErrorResult(ctx, "Failed to retrieve finding")
	}

	view := redactFindingForMCP(s.redactor, *f)
	return s.toolSuccessResult(ctx, map[string]any{
		"finding": view,
	})
}

type zeroTrustArgs struct {
	Host string `json:"host,omitempty"`
}

func (s *Server) callZeroTrustScore(ctx context.Context, rawArgs json.RawMessage) (CallToolResult, *RPCError) {
	var args zeroTrustArgs
	if err := decodeStrictParams(rawArgs, &args); err != nil {
		return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "Invalid arguments for kyuu_zero_trust_score"}
	}

	resolvedHost := strings.TrimSpace(s.redactor.Restore(strings.TrimSpace(args.Host)))

	findings, err := s.cfg.ReadDB.ListFindings(ctx, store.FindingFilter{TargetHost: resolvedHost})
	if err != nil {
		return s.toolErrorResult(ctx, "Failed to query findings for Zero Trust score")
	}
	facts, err := s.cfg.ReadDB.ListFacts(ctx, resolvedHost, "")
	if err != nil {
		return s.toolErrorResult(ctx, "Failed to query facts for Zero Trust score")
	}

	cov, err := s.coverage(ctx, resolvedHost)
	if err != nil {
		return s.toolErrorResult(ctx, "Failed to query audit coverage")
	}
	facts, findings = cov.Read(facts, findings)

	var zt core.ZeroTrustScore
	if s.cfg.ZeroTrustEval != nil {
		zt = s.cfg.ZeroTrustEval(ctx, facts, findings)
	} else {
		zt = evaluateZeroTrustFromStore(ctx, facts, findings, s.nowUTC())
	}

	view := redactZeroTrustForMCP(s.redactor, zt)
	return s.toolSuccessResult(ctx, map[string]any{
		"zero_trust": view,
		"coverage":   redactCoverageForMCP(s.redactor, cov),
	})
}

// evaluateZeroTrustFromStore computes the 6-law Zero Trust score via ztv2.EvaluateAllLaws (matching
// `kyuu audit` and Dashboard) and applies any explicit pre-assessed law facts (kind == "zerotrust_law").
func evaluateZeroTrustFromStore(ctx context.Context, facts []core.Fact, findings []core.Finding, now time.Time) core.ZeroTrustScore {
	eval := core.NewEvalContext(facts, nil, now)
	base := ztv2.EvaluateAllLaws(ctx, eval, findings)

	// Apply explicit pre-assessed law facts (kind == "zerotrust_law" or "zt_law_assessment") if present.
	laws := make([]core.ZeroTrustLawAssessment, len(base.Laws))
	copy(laws, base.Laws)
	indexByID := make(map[core.ZeroTrustLawID]int, len(laws))
	for i, l := range laws {
		indexByID[l.ID] = i
	}

	changed := false
	for _, fact := range facts {
		if fact.Kind != "zerotrust_law" && fact.Kind != "zt_law_assessment" {
			continue
		}
		lawID := core.ZeroTrustLawID(strings.ToUpper(strings.TrimSpace(strFromMap(fact.Data, "law_id"))))
		if lawID == "" {
			lawID = core.ZeroTrustLawID(strings.ToUpper(strings.TrimSpace(fact.Key)))
		}
		idx, ok := indexByID[lawID]
		if !ok {
			continue
		}
		st := core.ZeroTrustStatus(strings.ToLower(strings.TrimSpace(strFromMap(fact.Data, "status"))))
		if !st.Valid() {
			continue
		}
		laws[idx].Status = st
		if st == core.ZTNotAssessed {
			laws[idx].Score = nil
			laws[idx].FindingIDs = nil
			if sum := strings.TrimSpace(strFromMap(fact.Data, "summary")); sum != "" {
				laws[idx].Summary = sum
			} else {
				laws[idx].Summary = ztv2.NotAssessedLabel
			}
			changed = true
			continue
		}
		if st == core.ZTPass {
			laws[idx].FindingIDs = nil
		}
		if sc, hasScore := intFromMap(fact.Data, "score"); hasScore {
			laws[idx].Score = &sc
		} else {
			laws[idx].Score = nil
		}
		if sum := strings.TrimSpace(strFromMap(fact.Data, "summary")); sum != "" {
			laws[idx].Summary = sum
		}
		changed = true
	}

	if !changed {
		return base
	}
	return core.CalculateZeroTrustScore(laws)
}

type trapStatusArgs struct {
	Tier        string `json:"tier,omitempty"`
	ActiveOnly  *bool  `json:"active_only,omitempty"`
	RecentLimit *int   `json:"recent_limit,omitempty"`
}

func (s *Server) callTrapStatus(ctx context.Context, rawArgs json.RawMessage) (CallToolResult, *RPCError) {
	var args trapStatusArgs
	if err := decodeStrictParams(rawArgs, &args); err != nil {
		return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "Invalid arguments for kyuu_trap_status"}
	}

	var tier core.TrapTier
	if t := strings.ToLower(strings.TrimSpace(args.Tier)); t != "" {
		tier = core.TrapTier(t)
		if !tier.Valid() {
			return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "Parameter tier must be internal or external"}
		}
	}
	activeOnly := true
	if args.ActiveOnly != nil {
		activeOnly = *args.ActiveOnly
	}
	recentLimit := 20
	if args.RecentLimit != nil {
		recentLimit = *args.RecentLimit
	}
	if recentLimit < 0 {
		recentLimit = 0
	}
	if recentLimit > 100 {
		recentLimit = 100
	}

	issued, err := s.cfg.ReadDB.ListTraps(ctx, tier, activeOnly)
	if err != nil {
		return s.toolErrorResult(ctx, "Failed to query decoys")
	}

	events, err := s.cfg.ReadDB.ListTrapEvents(ctx, store.TrapEventFilter{
		Tier:            tier,
		ExcludeSelfTest: true,
	})
	if err != nil {
		return s.toolErrorResult(ctx, "Failed to query decoy trigger events")
	}
	if len(events) > recentLimit {
		events = events[:recentLimit]
	}

	trapViews := make([]MCPTrapView, 0, len(issued))
	for _, t := range issued {
		trapViews = append(trapViews, redactTrapForMCP(s.redactor, t))
	}

	triggerViews := make([]MCPTrapTriggerView, 0, len(events))
	for _, ev := range events {
		triggerViews = append(triggerViews, redactTrapEventForMCP(s.redactor, ev))
	}

	return s.toolSuccessResult(ctx, map[string]any{
		"active_only":     activeOnly,
		"decoy_count":     len(trapViews),
		"decoys":          trapViews,
		"recent_triggers": triggerViews,
	})
}

type reconDigestArgs struct {
	WindowHours int `json:"window_hours,omitempty"`
}

func (s *Server) callReconDigest(ctx context.Context, rawArgs json.RawMessage) (CallToolResult, *RPCError) {
	var args reconDigestArgs
	if err := decodeStrictParams(rawArgs, &args); err != nil {
		return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "Invalid arguments for kyuu_recon_digest"}
	}

	hours := args.WindowHours
	if hours <= 0 {
		hours = 24
	}
	if hours > 168 {
		hours = 168
	}

	windowDuration := time.Duration(hours) * time.Hour
	windowEnd := s.nowUTC()
	windowStart := windowEnd.Add(-windowDuration)
	prevEnd := windowEnd.Add(-7 * 24 * time.Hour)
	prevStart := prevEnd.Add(-windowDuration)

	currentEvents, err := s.cfg.ReadDB.ListTrapEvents(ctx, store.TrapEventFilter{
		Tier:            core.TrapTierExternal,
		Kind:            core.TrapEventRecon,
		ExcludeSelfTest: true,
		Since:           windowStart,
		Until:           windowEnd,
	})
	if err != nil {
		return s.toolErrorResult(ctx, "Failed to query current recon events")
	}

	prevEvents, err := s.cfg.ReadDB.ListTrapEvents(ctx, store.TrapEventFilter{
		Tier:            core.TrapTierExternal,
		Kind:            core.TrapEventRecon,
		ExcludeSelfTest: true,
		Since:           prevStart,
		Until:           prevEnd,
	})
	if err != nil {
		return s.toolErrorResult(ctx, "Failed to query baseline recon events")
	}

	digest := traps.AggregateReconDigest(currentEvents, prevEvents, windowStart, windowEnd)

	topPaths := make([]MCPReconPathView, 0, len(digest.TopPaths))
	for p, count := range digest.TopPaths {
		safePath := s.redactor.RedactText(llm.SanitizeAttackerPayload(p, 160))
		topPaths = append(topPaths, MCPReconPathView{
			Route: safePath,
			Hits:  count,
		})
	}
	sort.Slice(topPaths, func(i, j int) bool {
		if topPaths[i].Hits != topPaths[j].Hits {
			return topPaths[i].Hits > topPaths[j].Hits
		}
		return topPaths[i].Route < topPaths[j].Route
	})

	byASN := make([]MCPReconASNView, 0, len(digest.ByASN))
	for _, row := range digest.ByASN {
		byASN = append(byASN, MCPReconASNView{
			ASN:           llm.SanitizeAttackerPayload(row.ASN, 64),
			Hits:          row.Hits,
			TopPath:       s.redactor.RedactText(llm.SanitizeAttackerPayload(row.TopPath, 160)),
			UniqueIPs:     row.UniqueIPs,
			PrevWeekDelta: row.PrevWeekDelta,
		})
	}

	return s.toolSuccessResult(ctx, map[string]any{
		"id":           digest.ID,
		"severity":     string(digest.Severity),
		"window_start": digest.WindowStart.UTC().Format(time.RFC3339),
		"window_end":   digest.WindowEnd.UTC().Format(time.RFC3339),
		"total_hits":   digest.TotalHits,
		"top_paths":    topPaths,
		"by_asn":       byASN,
	})
}

type egressSummaryArgs struct {
	Host string `json:"host,omitempty"`
}

func (s *Server) callEgressSummary(ctx context.Context, rawArgs json.RawMessage) (CallToolResult, *RPCError) {
	var args egressSummaryArgs
	if err := decodeStrictParams(rawArgs, &args); err != nil {
		return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "Invalid arguments for kyuu_egress_summary"}
	}

	resolvedHost := strings.TrimSpace(s.redactor.Restore(strings.TrimSpace(args.Host)))

	allFindings, err := s.cfg.ReadDB.ListFindings(ctx, store.FindingFilter{TargetHost: resolvedHost})
	if err != nil {
		return s.toolErrorResult(ctx, "Failed to query egress findings")
	}
	allFacts, err := s.cfg.ReadDB.ListFacts(ctx, resolvedHost, "")
	if err != nil {
		return s.toolErrorResult(ctx, "Failed to query egress facts")
	}

	type hostAcc struct {
		rawHost      string
		policy       string
		unrestricted bool
		backend      string
		destSet      map[string]bool
		destOrdered  []string
	}
	hostsByID := make(map[string]*hostAcc)
	getAcc := func(h string) *hostAcc {
		key := strings.TrimSpace(h)
		if key == "" {
			key = "default"
		}
		acc := hostsByID[key]
		if acc == nil {
			acc = &hostAcc{
				rawHost: key,
				policy:  "Unknown",
				destSet: make(map[string]bool),
			}
			hostsByID[key] = acc
		}
		return acc
	}

	var egressFindings []core.Finding
	for _, f := range allFindings {
		if f.Status != "" && !f.Status.IsActive() {
			continue
		}
		if !isEgressFinding(f) {
			continue
		}
		egressFindings = append(egressFindings, f)

		h := f.Asset.Host
		if h == "" {
			h = f.Asset.ID
		}
		acc := getAcc(h)
		lowerRule := strings.ToLower(f.RuleID)
		lowerTitle := strings.ToLower(f.Title)
		if strings.Contains(lowerRule, "unrestricted") ||
			strings.Contains(lowerRule, "allow_all") ||
			strings.Contains(lowerTitle, "0.0.0.0/0") ||
			strings.Contains(lowerTitle, "unrestricted") {
			acc.unrestricted = true
			if acc.policy == "Unknown" {
				acc.policy = "allow_all (0.0.0.0/0)"
			}
		}
	}

	for _, fact := range allFacts {
		if !isEgressFact(fact) {
			continue
		}
		acc := getAcc(fact.TargetID)
		if pol := strFromMap(fact.Data, "default_outbound_policy", "default_policy", "outbound_policy", "default_output", "policy"); pol != "" {
			acc.policy = pol
			lowerPol := strings.ToLower(pol)
			if strings.Contains(lowerPol, "accept") || strings.Contains(lowerPol, "allow") || strings.Contains(lowerPol, "0.0.0.0/0") {
				acc.unrestricted = true
			}
		}
		if b, ok := boolFromMap(fact.Data, "unrestricted_outbound", "allow_all_outbound"); ok && b {
			acc.unrestricted = true
			if acc.policy == "Unknown" {
				acc.policy = "allow_all (0.0.0.0/0)"
			}
		}
		if fw := strFromMap(fact.Data, "firewall_backend", "backend"); fw != "" && acc.backend == "" {
			acc.backend = fw
		}
		for _, dest := range extractFactDestinations(fact.Data) {
			if !acc.destSet[dest] {
				acc.destSet[dest] = true
				acc.destOrdered = append(acc.destOrdered, dest)
			}
		}
	}

	hostKeys := make([]string, 0, len(hostsByID))
	for k := range hostsByID {
		hostKeys = append(hostKeys, k)
	}
	sort.Strings(hostKeys)

	policyViews := make([]MCPEgressPolicyHostView, 0, len(hostKeys))
	unrestrictedCount := 0
	for _, k := range hostKeys {
		acc := hostsByID[k]
		if acc.unrestricted {
			unrestrictedCount++
		}
		sort.Strings(acc.destOrdered)
		maxPreview := len(acc.destOrdered)
		if maxPreview > 20 {
			maxPreview = 20
		}
		redactedDests := make([]string, 0, maxPreview)
		for i := 0; i < maxPreview; i++ {
			redactedDests = append(redactedDests, redactDestinationToken(s.redactor, acc.destOrdered[i]))
		}
		policyViews = append(policyViews, MCPEgressPolicyHostView{
			Host:                    s.redactor.RedactHost(acc.rawHost),
			DefaultOutboundPolicy:   s.redactor.RedactText(llm.SanitizeAttackerPayload(acc.policy, 80)),
			UnrestrictedOutbound:    acc.unrestricted,
			FirewallBackend:         llm.SanitizeAttackerPayload(acc.backend, 32),
			ObservedDestinations24h: len(acc.destOrdered),
			ObservedDestinations:    redactedDests,
		})
	}

	rankedFindings := core.RankFindings(egressFindings)
	findingViews := make([]MCPFindingView, 0, len(rankedFindings))
	for _, f := range rankedFindings {
		findingViews = append(findingViews, redactFindingForMCP(s.redactor, f))
	}

	cov, err := s.coverage(ctx, resolvedHost)
	if err != nil {
		return s.toolErrorResult(ctx, "Failed to query audit coverage")
	}
	for _, fact := range allFacts {
		if fact.Kind == "host.meta" && hostsByID[fact.TargetID] == nil {
			cov.Unread = append(cov.Unread, core.UnreadPart{TargetID: fact.TargetID, Part: "outbound traffic"})
		}
	}

	return s.toolSuccessResult(ctx, map[string]any{
		"unrestricted_host_count": unrestrictedCount,
		"anomalous_finding_count": len(findingViews),
		"host_policies":           policyViews,
		"anomalous_findings":      findingViews,
		"coverage":                redactCoverageForMCP(s.redactor, cov),
	})
}

type askArgs struct {
	Query string `json:"query"`
}

func (s *Server) callAsk(ctx context.Context, rawArgs json.RawMessage) (CallToolResult, *RPCError) {
	var args askArgs
	if err := decodeStrictParams(rawArgs, &args); err != nil {
		return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "Invalid arguments for kyuu_ask"}
	}

	rawQuery := strings.TrimSpace(args.Query)
	if rawQuery == "" {
		return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "Parameter query cannot be empty"}
	}

	// Restore any session placeholders (such as HOST_01) inside the query so AskEngine matches underlying records,
	// then re-redact the entire result before returning to the external MCP client.
	internalQuery := s.redactor.Restore(rawQuery)
	res, err := s.askEngine.Ask(ctx, internalQuery, s.nowUTC())
	if err != nil {
		if errors.Is(err, llm.ErrEmptyQuery) {
			return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "Parameter query cannot be empty"}
		}
		return s.toolErrorResult(ctx, "Failed to execute read-only query")
	}

	findingViews := make([]MCPFindingView, 0, len(res.Findings))
	for _, f := range res.Findings {
		findingViews = append(findingViews, redactFindingForMCP(s.redactor, f))
	}

	maxFacts := len(res.MatchedFacts)
	if maxFacts > 30 {
		maxFacts = 30
	}
	factViews := make([]MCPFactSummaryView, 0, maxFacts)
	for i := 0; i < maxFacts; i++ {
		factViews = append(factViews, redactFactForMCP(s.redactor, res.MatchedFacts[i]))
	}

	redactedClauses := make([]llm.AskClause, 0, len(res.Plan.Clauses))
	for _, cl := range res.Plan.Clauses {
		cp := cl
		if len(cl.Hosts) > 0 {
			cp.Hosts = make([]string, len(cl.Hosts))
			for i, h := range cl.Hosts {
				cp.Hosts[i] = s.redactor.RedactHost(h)
			}
		}
		if len(cl.Keywords) > 0 {
			cp.Keywords = make([]string, len(cl.Keywords))
			for i, kw := range cl.Keywords {
				cp.Keywords[i] = s.redactor.RedactText(llm.SanitizeAttackerPayload(kw, 80))
			}
		}
		redactedClauses = append(redactedClauses, cp)
	}

	return s.toolSuccessResult(ctx, map[string]any{
		"query":         s.redactor.RedactText(llm.SanitizeAttackerPayload(rawQuery, 400)),
		"summary":       ui.SanitizeCopy(s.redactor.RedactText(res.Summary)),
		"llm_used":      res.LLMUsed,
		"plan":          llm.AskFilterPlan{Clauses: redactedClauses},
		"finding_count": len(findingViews),
		"findings":      findingViews,
		"matched_facts": factViews,
		"coverage": redactCoverageForMCP(s.redactor, core.Coverage{
			Audited: res.Audited, FailedSources: res.FailedSources, Unread: res.Unread,
		}),
	})
}

type enforcementStatusArgs struct {
	Status string `json:"status,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

func (s *Server) callEnforcementStatus(ctx context.Context, rawArgs json.RawMessage) (CallToolResult, *RPCError) {
	var args enforcementStatusArgs
	if err := decodeStrictParams(rawArgs, &args); err != nil {
		return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "Invalid arguments for kyuu_enforcement_status"}
	}
	limit := args.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}

	statusFilter := strings.ToLower(strings.TrimSpace(args.Status))
	var filter core.EnforcementFilter
	filter.Limit = limit
	switch statusFilter {
	case "", "all":
	case "active":
		filter.Statuses = []core.EnforcementStatus{core.EnforcementActive, core.EnforcementApplying}
	case "pending":
		filter.Statuses = []core.EnforcementStatus{core.EnforcementPending}
	case "rolled_back":
		filter.Statuses = []core.EnforcementStatus{core.EnforcementRolledBack}
	case "rejected":
		filter.Statuses = []core.EnforcementStatus{core.EnforcementRejected}
	case "expired":
		filter.Statuses = []core.EnforcementStatus{core.EnforcementExpired}
	default:
		return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "Invalid status filter for kyuu_enforcement_status"}
	}

	configuredMode := "observe"
	localWAFEnabled := false
	localWAFEngine := ""
	if s.cfg.EnforcementConfig != nil {
		if m := strings.TrimSpace(s.cfg.EnforcementConfig.Mode); m != "" {
			configuredMode = m
		}
		localWAFEnabled = s.cfg.EnforcementConfig.LocalWAF.Enabled
		localWAFEngine = strings.TrimSpace(s.cfg.EnforcementConfig.LocalWAF.Engine)
	}
	effectiveMode := configuredMode
	stopped := false

	var (
		actions      = []MCPEnforcementActionView{}
		activeCount  int
		pendingCount int
		totalCount   int
	)
	if enfDB, ok := s.cfg.ReadDB.(ReadOnlyEnforcementStore); ok {
		if override, err := enfDB.EnforcementState(ctx, "mode_override"); err == nil && strings.TrimSpace(override) != "" {
			effectiveMode = strings.TrimSpace(override)
			if effectiveMode == "observe" {
				stopped = true
			}
		}
		allRecs, err := enfDB.ListEnforcementRecords(ctx, core.EnforcementFilter{Limit: 200})
		if err == nil {
			totalCount = len(allRecs)
			for _, r := range allRecs {
				switch r.Status {
				case core.EnforcementActive, core.EnforcementApplying:
					activeCount++
				case core.EnforcementPending:
					pendingCount++
				}
			}
		}
		filtered, err := enfDB.ListEnforcementRecords(ctx, filter)
		if err == nil {
			actions = make([]MCPEnforcementActionView, 0, len(filtered))
			for _, r := range filtered {
				actions = append(actions, redactEnforcementRecordForMCP(s.redactor, r))
			}
		}
	}

	return s.toolSuccessResult(ctx, map[string]any{
		"configured_mode":   configuredMode,
		"effective_mode":    effectiveMode,
		"stopped":           stopped,
		"local_waf_enabled": localWAFEnabled,
		"local_waf_engine":  localWAFEngine,
		"counts": map[string]any{
			"active":  activeCount,
			"pending": pendingCount,
			"total":   totalCount,
		},
		"action_count": len(actions),
		"actions":      actions,
	})
}

type autoDefenseStatusArgs struct {
	RecentLimit *int `json:"recent_limit,omitempty"`
}

func (s *Server) callAutoDefenseStatus(ctx context.Context, rawArgs json.RawMessage) (CallToolResult, *RPCError) {
	var args autoDefenseStatusArgs
	if err := decodeStrictParams(rawArgs, &args); err != nil {
		return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "Invalid arguments for kyuu_auto_defense_status"}
	}
	recentLimit := 20
	if args.RecentLimit != nil {
		recentLimit = *args.RecentLimit
		if recentLimit < 0 || recentLimit > 50 {
			return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "recent_limit must be between 0 and 50"}
		}
	}

	var ad core.AutoDefenseConfig
	if s.cfg.AutoDefensePolicy != nil {
		ad = *s.cfg.AutoDefensePolicy
	}
	mode := strings.TrimSpace(ad.Mode)
	if mode == "" {
		mode = core.AutoDefenseModeObserve
	}
	minSev := strings.TrimSpace(ad.MinSeverity)
	if minSev == "" {
		minSev = string(core.DefaultAutoDefenseMinSeverity)
	}
	minConf := ad.MinConfidence
	if minConf <= 0 {
		minConf = core.DefaultAutoDefenseMinConfidence
	}
	maxWakes := ad.MaxWakesPerHour
	if maxWakes <= 0 {
		maxWakes = core.DefaultAutoDefenseMaxWakesPerHr
	}
	wafBackend := strings.TrimSpace(ad.WAFBackend)
	if wafBackend == "" {
		wafBackend = "auto"
	}
	wafAction := strings.TrimSpace(ad.WAFDefaultAction)
	if wafAction == "" {
		wafAction = core.DefaultAutoDefenseWAFAction
	}

	recent := []MCPEnforcementActionView{}
	if recentLimit > 0 {
		if enfDB, ok := s.cfg.ReadDB.(ReadOnlyEnforcementStore); ok {
			if recs, err := enfDB.ListEnforcementRecords(ctx, core.EnforcementFilter{Limit: recentLimit}); err == nil {
				for _, r := range recs {
					recent = append(recent, redactEnforcementRecordForMCP(s.redactor, r))
				}
			}
		}
	}

	return s.toolSuccessResult(ctx, map[string]any{
		"enabled":                   ad.Enabled,
		"mode":                      mode,
		"allow_waf_modify":          ad.AllowWAFModify,
		"allow_firewall_hot_deploy": ad.AllowFirewallHotDeploy,
		"min_severity":              minSev,
		"min_confidence":            minConf,
		"max_wakes_per_hour":        maxWakes,
		"waf_backend":               wafBackend,
		"default_waf_action":        wafAction,
		"webhook_enabled":           ad.WebhookEnabled,
		"tarpit_watcher_configured": strings.TrimSpace(ad.TarpitSnapshotPath) != "",
		"access_log_watchers_count": len(ad.AccessLogPaths),
		"ssh_log_watchers_count":    len(ad.SSHLogPaths),
		"recent_actions_count":      len(recent),
		"recent_actions":            recent,
	})
}

type assetGraphArgs struct {
	Host             string `json:"host,omitempty"`
	Kind             string `json:"kind,omitempty"`
	IncludeMitigated *bool  `json:"include_mitigated,omitempty"`
}

func (s *Server) callAssetGraph(ctx context.Context, rawArgs json.RawMessage) (CallToolResult, *RPCError) {
	var args assetGraphArgs
	if err := decodeStrictParams(rawArgs, &args); err != nil {
		return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "Invalid arguments for kyuu_asset_graph"}
	}

	facts, err := s.cfg.ReadDB.ListFacts(ctx, "", "")
	if err != nil {
		return s.toolErrorResult(ctx, "Failed to read stored facts for topology")
	}
	findings, err := s.cfg.ReadDB.ListFindings(ctx, store.FindingFilter{ActiveOnly: true})
	if err != nil {
		return s.toolErrorResult(ctx, "Failed to read stored findings for topology")
	}
	trapList, _ := s.cfg.ReadDB.ListTraps(ctx, "", true)
	redactedTraps := make([]core.IssuedTrap, len(trapList))
	for i, tr := range trapList {
		cleaned := tr
		cleaned.DefangedURL = redactAndDefangTrapURL(s.redactor, tr)
		cleaned.Location = redactTrapLocation(s.redactor, tr.Location, tr.Tier)
		cleaned.CallbackURL = ""
		cleaned.TokenID = ""
		cleaned.CredentialHint = ""
		cleaned.Metadata = nil
		redactedTraps[i] = cleaned
	}

	trapEvents, _ := s.cfg.ReadDB.ListTrapEvents(ctx, store.TrapEventFilter{ExcludeSelfTest: true})
	if len(trapEvents) > 200 {
		trapEvents = trapEvents[:200]
	}
	redactedTrapEvents := make([]core.TrapTriggerEvent, len(trapEvents))
	for i, ev := range trapEvents {
		cleaned := ev
		cleaned.TokenID = ""
		cleaned.CredentialUsed = ""
		cleaned.Headers = nil
		cleaned.RequestSummary = ""
		cleaned.UserAgent = ""
		cleaned.RoutePath = ""
		redactedTrapEvents[i] = cleaned
	}

	var enfRecs []core.EnforcementRecord
	if enfDB, ok := s.cfg.ReadDB.(ReadOnlyEnforcementStore); ok {
		enfRecs, _ = enfDB.ListEnforcementRecords(ctx, core.EnforcementFilter{Limit: 200})
	}

	graph := topology.BuildAssetGraphFromInput(topology.GraphInput{
		Facts:       facts,
		Findings:    findings,
		Traps:       redactedTraps,
		TrapEvents:  redactedTrapEvents,
		Enforcement: enfRecs,
		Now:         s.nowUTC(),
	})

	var filterOpts topology.FilterOptions
	if h := strings.TrimSpace(args.Host); h != "" {
		filterOpts.Host = s.redactor.Restore(h)
	}
	if k := strings.ToLower(strings.TrimSpace(args.Kind)); k != "" {
		nk := topology.NodeKind(k)
		switch nk {
		case topology.NodeEdgeCDN, topology.NodeDomain, topology.NodeHost, topology.NodePortService,
			topology.NodeProxyRoute, topology.NodeContainer, topology.NodeAIService,
			topology.NodeADDomain, topology.NodeCanaryTrap, topology.NodeAttackerIP:
			filterOpts.Kinds = []topology.NodeKind{nk}
		default:
			return CallToolResult{}, &RPCError{Code: CodeInvalidParams, Message: "Invalid node kind filter for kyuu_asset_graph"}
		}
	}
	if args.IncludeMitigated != nil {
		filterOpts.IncludeMitigated = args.IncludeMitigated
	}
	if filterOpts.Host != "" || len(filterOpts.Kinds) > 0 || filterOpts.IncludeMitigated != nil {
		graph = graph.Filter(filterOpts)
	}

	cov, err := s.coverage(ctx, filterOpts.Host)
	if err != nil {
		return s.toolErrorResult(ctx, "Failed to query audit coverage")
	}

	nodes, edges, stats := redactTopologyGraphForMCP(s.redactor, graph)
	return s.toolSuccessResult(ctx, map[string]any{
		"generated_at": graph.GeneratedAt.UTC().Format(time.RFC3339),
		"stats":        stats,
		"nodes":        nodes,
		"edges":        edges,
		"coverage":     redactCoverageForMCP(s.redactor, cov),
	})
}

func isEgressFinding(f core.Finding) bool {
	mod := strings.ToLower(f.Module)
	rule := strings.ToLower(f.RuleID)
	title := strings.ToLower(f.Title)
	return strings.Contains(mod, "egress") ||
		strings.Contains(mod, "module-3") ||
		strings.HasPrefix(rule, "egress.") ||
		strings.Contains(rule, "outbound") ||
		strings.Contains(title, "egress") ||
		strings.Contains(title, "outbound")
}

func isEgressFact(fact core.Fact) bool {
	k := strings.ToLower(fact.Kind)
	c := strings.ToLower(fact.Collector)
	return strings.Contains(k, "egress") ||
		strings.Contains(k, "outbound") ||
		strings.Contains(k, "ufw") ||
		strings.Contains(k, "nftables") ||
		strings.Contains(k, "iptables") ||
		strings.Contains(k, "conntrack") ||
		strings.Contains(k, "dns_query") ||
		strings.Contains(c, "egress")
}

func redactDestinationToken(r *llm.Redactor, dest string) string {
	trimmed := strings.TrimSpace(dest)
	if trimmed == "" {
		return ""
	}
	if ipOut := r.RedactIP(trimmed); ipOut != trimmed {
		return ipOut
	}
	if colon := strings.LastIndexByte(trimmed, ':'); colon > 0 && !strings.Contains(trimmed[:colon], ":") {
		hostPart := trimmed[:colon]
		portPart := trimmed[colon:]
		return r.RedactHost(hostPart) + portPart
	}
	return r.RedactHost(trimmed)
}

func extractFactDestinations(data map[string]any) []string {
	if len(data) == 0 {
		return nil
	}
	var out []string
	for _, key := range []string{"destination", "dest_ip", "dst_ip", "remote_ip", "remote_addr", "domain", "query_name", "qname", "fqdn"} {
		if s := strFromMap(data, key); s != "" {
			out = append(out, s)
		}
	}
	if rawList, ok := data["destinations"]; ok {
		switch tv := rawList.(type) {
		case []string:
			for _, item := range tv {
				if t := strings.TrimSpace(item); t != "" {
					out = append(out, t)
				}
			}
		case []any:
			for _, item := range tv {
				if s, isStr := item.(string); isStr {
					if t := strings.TrimSpace(s); t != "" {
						out = append(out, t)
					}
				}
			}
		}
	}
	return out
}

func strFromMap(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, isStr := v.(string); isStr && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func boolFromMap(m map[string]any, keys ...string) (bool, bool) {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if b, isBool := v.(bool); isBool {
				return b, true
			}
		}
	}
	return false, false
}

func intFromMap(m map[string]any, keys ...string) (int, bool) {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch tv := v.(type) {
			case int:
				return tv, true
			case int64:
				return int(tv), true
			case float64:
				return int(tv), true
			}
		}
	}
	return 0, false
}
