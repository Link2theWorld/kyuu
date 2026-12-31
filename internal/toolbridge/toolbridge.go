// Package toolbridge lends KYUU's tools to a coding CLI for the time of one run. The CLI calls them over the Model
// Context Protocol on a loopback port, so it can look into something step by step with the loop it was built for.
// Every tool runs inside KYUU, which redacts the result. The CLI never gets a login, a key or a real address.
package toolbridge

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	path            = "/mcp"
	maxRequestBytes = 1 << 20
	maxResultRunes  = 24_000
	defaultMaxCalls = 60
	protocol        = "2025-06-18"
)

var protocols = map[string]bool{"2024-11-05": true, "2025-03-26": true, protocol: true}

// Tool is one thing that an agent may do. Run returns what the model may see: it has to be redacted already.
type Tool struct {
	Name string
	// Act decides together with the working mode whether it runs, see core.JudgeAgentAct.
	Act core.AgentAct
	// Judged tools go through the enforcement engine, which applies the working mode and asks the person by itself.
	Judged bool
	// About names what the tool would change, for the question to the person. nil: the server or zone in args.
	About       func(ctx context.Context, args map[string]any) string
	Description string
	Schema      map[string]any
	ReadOnly    bool // a CLI may call it several times at once
	Run         func(ctx context.Context, args map[string]any) (any, error)
}

// Text is a long text with lines, such as source code. It has no secret in it any more. The names of servers and
// addresses in it still have to be redacted.
type Text string

// Bridge serves the tools of one run.
type Bridge struct {
	ctx    context.Context
	cancel context.CancelFunc
	tools  []Tool
	token  string
	addr   string
	server *http.Server
	done   chan struct{}

	mu    sync.Mutex
	calls int
	max   int
}

// Start listens on a free loopback port. Close ends every call that is still running.
func Start(ctx context.Context, tools []Tool) (*Bridge, error) {
	if len(tools) == 0 {
		return nil, errors.New("toolbridge: no tools")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b := &Bridge{tools: tools, token: hex.EncodeToString(raw), addr: ln.Addr().String(), done: make(chan struct{}), max: defaultMaxCalls}
	b.ctx, b.cancel = context.WithCancel(ctx)
	b.server = &http.Server{Handler: b, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() {
		defer close(b.done)
		_ = b.server.Serve(ln)
	}()
	return b, nil
}

// Allow sets how many calls the run gets.
func (b *Bridge) Allow(calls int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.max = calls
}

// URL is where the CLI finds the tools.
func (b *Bridge) URL() string { return "http://" + b.addr + path }

// Token has to be in the Authorization header of every request.
func (b *Bridge) Token() string { return b.token }

// Close stops the listener.
func (b *Bridge) Close() {
	b.cancel()
	_ = b.server.Close()
	<-b.done
}

type request struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ServeHTTP answers the CLI. A page in a browser can reach a loopback port too, which is why the name in Host and the
// Origin are looked at besides the token.
func (b *Bridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	given, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	switch {
	case r.Host != b.addr || r.Header.Get("Origin") != "":
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	case !ok || subtle.ConstantTimeCompare([]byte(given), []byte(b.token)) != 1:
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	case r.URL.Path != path:
		http.NotFound(w, r)
		return
	case r.Method != http.MethodPost: // there is no stream to open and no session to end
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err != nil {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	var req request
	if err := json.Unmarshal(raw, &req); err != nil || req.Version != "2.0" {
		reply(w, nil, nil, &rpcError{-32600, "invalid request"})
		return
	}
	if len(req.ID) == 0 { // a notification
		w.WriteHeader(http.StatusAccepted)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(b.ctx, cancel)()
	result, fail := b.handle(ctx, req)
	reply(w, req.ID, result, fail)
}

func reply(w http.ResponseWriter, id json.RawMessage, result any, fail *rpcError) {
	if id == nil {
		id = json.RawMessage("null")
	}
	out := map[string]any{"jsonrpc": "2.0", "id": id}
	if fail != nil {
		out["error"] = fail
	} else {
		out["result"] = result
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (b *Bridge) handle(ctx context.Context, req request) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		var p struct {
			Version string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if !protocols[p.Version] {
			p.Version = protocol
		}
		return map[string]any{
			"protocolVersion": p.Version,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "kyuu", "version": "1"},
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		list := make([]map[string]any, 0, len(b.tools))
		for _, t := range b.tools {
			about := map[string]any{"name": t.Name, "description": t.Description, "inputSchema": t.Schema}
			if t.ReadOnly {
				about["annotations"] = map[string]any{"readOnlyHint": true}
			}
			list = append(list, about)
		}
		return map[string]any{"tools": list}, nil
	case "tools/call":
		var p struct {
			Name string         `json:"name"`
			Args map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, &rpcError{-32602, "invalid parameters"}
		}
		for _, t := range b.tools {
			if t.Name == p.Name {
				return b.call(ctx, t, p.Args), nil
			}
		}
		return nil, &rpcError{-32602, "unknown tool"}
	default:
		return nil, &rpcError{-32601, "unknown method"}
	}
}

func (b *Bridge) call(ctx context.Context, t Tool, args map[string]any) any {
	b.mu.Lock()
	b.calls++
	spent := b.calls > b.max
	b.mu.Unlock()
	if spent {
		return content("No calls are left. Answer with what you have.", true)
	}
	if args == nil {
		args = map[string]any{}
	}
	out, err := t.Run(ctx, args)
	if err != nil {
		return content(err.Error(), true)
	}
	text, ok := out.(string)
	if !ok {
		raw, err := json.Marshal(out)
		if err != nil {
			return content("The result could not be written.", true)
		}
		text = string(raw)
	}
	return content(text, false)
}

func content(text string, failed bool) any {
	if r := []rune(text); len(r) > maxResultRunes {
		text = string(r[:maxResultRunes]) + " (cut)"
	}
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": failed}
}
