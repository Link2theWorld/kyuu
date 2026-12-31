package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
)

const (
	// JSONRPCVersion is the mandatory JSON-RPC version string.
	JSONRPCVersion = "2.0"

	// DefaultProtocolVersion is the default Model Context Protocol wire version negotiated during initialize.
	DefaultProtocolVersion = "2024-11-05"

	// ServerName identifies KYUU's read-only MCP server in InitializeResult.
	ServerName = "kyuu-mcp-readonly"

	// ServerVersion reports the KYUU v0.5 MCP capability version.
	ServerVersion = "0.14.0"

	// maxMCPMessageBytes caps a single JSON-RPC frame (1 MiB) memory guardrails.
	maxMCPMessageBytes = 1 << 20
)

// Standard JSON-RPC 2.0 error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

var supportedProtocolVersions = map[string]bool{
	"2024-11-05": true,
	"2025-03-26": true,
	"2025-06-18": true,
}

// RPCRequest models a JSON-RPC 2.0 request or notification.
// When ID is nil (omitted on wire), the message is a JSON-RPC notification and produces no response frame.
type RPCRequest struct {
	JSONRPC string           `json:"jsonrpc"`
	ID      *json.RawMessage `json:"id,omitempty"`
	Method  string           `json:"method"`
	Params  json.RawMessage  `json:"params,omitempty"`
}

// IsNotification reports whether the request omitted the "id" member per JSON-RPC 2.0.
func (r RPCRequest) IsNotification() bool {
	return r.ID == nil
}

// RPCError models a JSON-RPC 2.0 error payload.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// RPCResponse models a JSON-RPC 2.0 response frame.
type RPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// ImplementationInfo describes client or server name/version metadata during MCP initialization.
type ImplementationInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// InitializeParams models the client payload for MCP "initialize".
type InitializeParams struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    map[string]any     `json:"capabilities,omitempty"`
	ClientInfo      ImplementationInfo `json:"clientInfo,omitempty"`
}

// ToolsCapability advertises MCP tool listing support.
type ToolsCapability struct {
	ListChanged bool `json:"listChanged"`
}

// ServerCapabilities advertises strictly read-only tool capabilities (zero sampling/write capabilities).
type ServerCapabilities struct {
	Tools *ToolsCapability `json:"tools,omitempty"`
}

// InitializeResult is returned by MCP "initialize".
type InitializeResult struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    ServerCapabilities `json:"capabilities"`
	ServerInfo      ImplementationInfo `json:"serverInfo"`
	Instructions    string             `json:"instructions,omitempty"`
}

// ToolAnnotations communicates read-only, non-destructive semantics to MCP hosts.
type ToolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    bool   `json:"readOnlyHint"`
	DestructiveHint bool   `json:"destructiveHint"`
	IdempotentHint  bool   `json:"idempotentHint"`
	OpenWorldHint   bool   `json:"openWorldHint"`
}

// ToolDefinition describes one exposed read-only MCP tool in "tools/list".
type ToolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations ToolAnnotations `json:"annotations"`
}

// ListToolsResult is returned by MCP "tools/list".
type ListToolsResult struct {
	Tools []ToolDefinition `json:"tools"`
}

// CallToolParams models the parameters to MCP "tools/call".
type CallToolParams struct {
	// Transport metadata belongs to the client and is never passed to tool arguments.
	Meta      map[string]json.RawMessage `json:"_meta,omitempty"`
	Name      string                    `json:"name"`
	Arguments json.RawMessage           `json:"arguments,omitempty"`
}

// ToolContent represents a single content block inside CallToolResult.
type ToolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// CallToolResult is returned by MCP "tools/call".
type CallToolResult struct {
	Content []ToolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

type frameMode int

const (
	frameNewline frameMode = iota
	frameContentLength
)

// readMCPFrame reads a single JSON-RPC message supporting both:
//  1. Standard MCP newline-delimited JSON-RPC (`{"jsonrpc":"2.0",...}\n`)
//  2. Content-Length HTTP-header framing (`Content-Length: <N>\r\n\r\n<json>`)
func readMCPFrame(br *bufio.Reader) ([]byte, frameMode, error) {
	for {
		line, err := readBoundedLine(br, maxMCPMessageBytes)
		if err != nil {
			if errors.Is(err, io.EOF) && len(bytes.TrimSpace(line)) == 0 {
				return nil, frameNewline, io.EOF
			}
			if len(bytes.TrimSpace(line)) == 0 {
				return nil, frameNewline, err
			}
		}

		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			if err != nil {
				return nil, frameNewline, err
			}
			continue
		}

		// Case 1: Newline-delimited JSON object or batch array.
		if trimmed[0] == '{' || trimmed[0] == '[' {
			return trimmed, frameNewline, nil
		}

		// Case 2: Content-Length header block.
		lower := strings.ToLower(string(trimmed))
		if strings.HasPrefix(lower, "content-length:") || strings.HasPrefix(lower, "content-type:") {
			contentLen := -1
			if strings.HasPrefix(lower, "content-length:") {
				valStr := strings.TrimSpace(string(trimmed[len("content-length:"):]))
				n, convErr := strconv.Atoi(valStr)
				if convErr != nil || n < 0 || n > maxMCPMessageBytes {
					return nil, frameContentLength, fmt.Errorf("mcp: invalid Content-Length %q", valStr)
				}
				contentLen = n
			}

			// Read remaining headers until blank separator line.
			for {
				hdrLine, hdrErr := readBoundedLine(br, 8192)
				if hdrErr != nil && len(hdrLine) == 0 {
					return nil, frameContentLength, hdrErr
				}
				hdrTrim := bytes.TrimSpace(hdrLine)
				if len(hdrTrim) == 0 {
					break
				}
				hdrLower := strings.ToLower(string(hdrTrim))
				if strings.HasPrefix(hdrLower, "content-length:") {
					valStr := strings.TrimSpace(string(hdrTrim[len("content-length:"):]))
					n, convErr := strconv.Atoi(valStr)
					if convErr != nil || n < 0 || n > maxMCPMessageBytes {
						return nil, frameContentLength, fmt.Errorf("mcp: invalid Content-Length %q", valStr)
					}
					contentLen = n
				}
				if hdrErr != nil {
					return nil, frameContentLength, hdrErr
				}
			}

			if contentLen < 0 {
				return nil, frameContentLength, errors.New("mcp: missing Content-Length header")
			}
			payload := make([]byte, contentLen)
			if _, readErr := io.ReadFull(br, payload); readErr != nil {
				return nil, frameContentLength, readErr
			}
			return payload, frameContentLength, nil
		}

		// Malformed non-JSON line: pass through to JSON-RPC parser so it returns standard -32700 Parse error.
		return trimmed, frameNewline, nil
	}
}

func readBoundedLine(br *bufio.Reader, limit int) ([]byte, error) {
	var buf bytes.Buffer
	for {
		chunk, isPrefix, err := br.ReadLine()
		if buf.Len()+len(chunk) > limit {
			return nil, errors.New("mcp: message exceeds maximum size limit")
		}
		buf.Write(chunk)
		if err != nil {
			return buf.Bytes(), err
		}
		if !isPrefix {
			return buf.Bytes(), nil
		}
	}
}

func writeMCPFrame(w io.Writer, payload []byte, mode frameMode) error {
	if len(payload) == 0 {
		return nil
	}
	if mode == frameContentLength {
		header := fmt.Sprintf("Content-Length: %d\r\n\r\n", len(payload))
		if _, err := io.WriteString(w, header); err != nil {
			return err
		}
		_, err := w.Write(payload)
		return err
	}
	var out bytes.Buffer
	out.Grow(len(payload) + 1)
	out.Write(payload)
	out.WriteByte('\n')
	_, err := w.Write(out.Bytes())
	return err
}

// ServeStdio runs the read-only MCP JSON-RPC loop over in/out until EOF or ctx cancellation.
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	if in == nil || out == nil {
		return errors.New("mcp: stdio reader and writer are required")
	}
	br := bufio.NewReader(in)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		frame, mode, err := readMCPFrame(br)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}

		respBytes, err := s.HandleJSONRPC(ctx, frame)
		if err != nil {
			return err
		}
		if len(respBytes) == 0 {
			continue
		}
		if err := writeMCPFrame(out, respBytes, mode); err != nil {
			return err
		}
	}
}

// ValidateLocalListenAddr ensures optional HTTP MCP endpoints bind strictly to loopback interfaces
// (127.0.0.1, ::1, or localhost) rather than 0.0.0.0 or public interfaces.
func ValidateLocalListenAddr(addr string) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return errors.New("mcp: listen address cannot be empty")
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("mcp: invalid listen address %q: %w", addr, err)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("mcp: wildcard bind address prohibited; bind to 127.0.0.1 or [::1]")
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("mcp: non-loopback bind address %q prohibited for local MCP server", host)
	}
	return nil
}

// HTTPHandler returns an http.ServeMux mounting the read-only MCP JSON-RPC endpoint at POST /mcp.
func (s *Server) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/mcp", s)
	return mux
}

// ListenAndServeLocalHTTP binds the read-only HTTP POST /mcp endpoint strictly to a validated loopback address
// (refusing 0.0.0.0 or non-loopback interfaces) and shuts down cleanly when ctx is cancelled.
func (s *Server) ListenAndServeLocalHTTP(ctx context.Context, addr string) error {
	if err := ValidateLocalListenAddr(addr); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	httpSrv := &http.Server{
		Handler:           loopbackRemoteGuard(s.HTTPHandler()),
		ReadHeaderTimeout: 5_000_000_000,  // 5s
		ReadTimeout:       15_000_000_000, // 15s
		WriteTimeout:      30_000_000_000, // 30s
		IdleTimeout:       60_000_000_000, // 60s
	}
	errCh := make(chan error, 1)
	go func() {
		if serveErr := httpSrv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		_ = httpSrv.Close()
		return nil
	case serveErr := <-errCh:
		return serveErr
	}
}

func loopbackRemoteGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
		if err != nil {
			host = strings.TrimSpace(r.RemoteAddr)
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ServeHTTP handles read-only MCP JSON-RPC 2.0 requests over HTTP POST (/mcp).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// A page in a browser reaches a loopback port too, by its address or by a name that is given this address. A browser
	// names the page in Origin with every POST, and no MCP client sends one.
	if r.Header.Get("Origin") != "" || !isLocalHost(r.Host) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/json" {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}

	if expected := strings.TrimSpace(s.cfg.BearerToken); expected != "" {
		got := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer"))
		if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
	}

	defer r.Body.Close()
	limited := io.LimitReader(r.Body, maxMCPMessageBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}
	if len(raw) > maxMCPMessageBytes {
		http.Error(w, "Request entity too large", http.StatusRequestEntityTooLarge)
		return
	}

	respBytes, err := s.HandleJSONRPC(r.Context(), raw)
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if len(respBytes) == 0 {
		// JSON-RPC notification (e.g. notifications/initialized) produces 202 Accepted with empty body.
		w.WriteHeader(http.StatusAccepted)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
}

// isLocalHost reports whether a Host header names this computer. The port in it can be that of a tunnel.
func isLocalHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

func marshalCompactJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
