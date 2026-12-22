package decoyinference

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ollamaVersion is the version reported by /api/version.
const ollamaVersion = "0.12.6"

const ollamaTimeLayout = "2006-01-02T15:04:05.999999999Z07:00"

// findOllama resolves a model name with or without its tag.
func (s *Service) findOllama(name string) (ollamaModel, bool) {
	name = strings.TrimPrefix(strings.TrimPrefix(name, "registry.ollama.ai/"), "library/")
	for _, m := range s.ollama {
		if strings.EqualFold(m.Name, ollamaTag(name)) {
			return m, true
		}
	}
	return ollamaModel{}, false
}

func (x *exchange) ollamaError(status int, message string) {
	x.respondJSON(status, orderedObject{{"error", message}})
}

// serveOllama routes the native Ollama API.
func (x *exchange) serveOllama() {
	path := x.req.URL.Path
	get := x.req.Method == http.MethodGet || x.req.Method == http.MethodHead
	type route struct {
		method  string
		handler func()
	}
	routes := map[string]route{
		"/":               {"GET", func() { x.respond(http.StatusOK, "text/plain; charset=utf-8", []byte("Ollama is running")) }},
		"/api/version":    {"GET", func() { x.respondJSON(http.StatusOK, orderedObject{{"version", ollamaVersion}}) }},
		"/api/tags":       {"GET", x.ollamaTags},
		"/api/ps":         {"GET", x.ollamaPS},
		"/api/show":       {"POST", x.ollamaShow},
		"/api/chat":       {"POST", x.ollamaChat},
		"/api/generate":   {"POST", x.ollamaGenerate},
		"/api/embed":      {"POST", x.ollamaEmbed},
		"/api/embeddings": {"POST", x.ollamaEmbeddings},
		"/api/pull":       {"POST", x.ollamaPull},
		"/api/push":       {"POST", x.ollamaPush},
		"/api/create":     {"POST", x.ollamaCreate},
		"/api/copy":       {"POST", x.ollamaCopy},
		"/api/delete":     {"DELETE", x.ollamaDelete},
	}
	r, ok := routes[path]
	if !ok && strings.HasPrefix(path, "/api/blobs/") {
		// A blob check finds nothing and an upload is refused.
		if get {
			x.respond(http.StatusNotFound, "text/plain", nil)
			return
		}
		r, ok = route{"POST", func() {
			x.ollamaError(http.StatusInternalServerError, "open /root/.ollama/models/blobs: permission denied")
		}}, true
	}
	if !ok {
		x.unknown = true
		release, _ := x.readBody()
		defer release()
		x.respond(http.StatusNotFound, "text/plain", []byte("404 page not found"))
		return
	}
	if (r.method == "GET") != get || (!get && x.req.Method != r.method) {
		x.respond(http.StatusMethodNotAllowed, "text/plain", []byte("405 method not allowed"))
		return
	}
	if get {
		r.handler()
		return
	}
	release, err := x.readBody()
	defer release()
	switch {
	case errors.Is(err, errBodyTooLarge):
		x.ollamaError(http.StatusBadRequest, "the input length exceeds the context length")
	case err != nil:
		x.ollamaError(http.StatusBadRequest, "unexpected EOF")
	default:
		r.handler()
	}
}

func (x *exchange) ollamaDecode(v any) bool {
	if err := json.Unmarshal(x.body, v); err != nil {
		x.ollamaError(http.StatusBadRequest, goJSONError(err, x.body))
		return false
	}
	return true
}

// ollamaModel resolves the model or answers with the server's error.
func (x *exchange) ollamaModel(name string) (ollamaModel, bool) {
	x.meta.Model = cleanName(name)
	if name == "" {
		x.ollamaError(http.StatusBadRequest, "model is required")
		return ollamaModel{}, false
	}
	m, ok := x.s.findOllama(name)
	if !ok {
		x.ollamaError(http.StatusNotFound, fmt.Sprintf("model '%s' not found", SafeText(name, 128, false)))
		return ollamaModel{}, false
	}
	return m, true
}

func (m ollamaModel) details() orderedObject {
	return orderedObject{{"parent_model", ""}, {"format", "gguf"}, {"family", m.Family}, {"families", []string{m.Family}},
		{"parameter_size", m.Parameters}, {"quantization_level", m.Quantization}}
}

func (x *exchange) ollamaTags() {
	list := []any{}
	for _, m := range x.s.ollama {
		list = append(list, orderedObject{{"name", m.Name}, {"model", m.Name}, {"modified_at", m.Modified.Format(ollamaTimeLayout)},
			{"size", m.Size}, {"digest", m.Digest}, {"details", m.details()}})
	}
	x.respondJSON(http.StatusOK, orderedObject{{"models", list}})
}

// ollamaPS lists the model used last, for the five minutes a model stays loaded.
func (x *exchange) ollamaPS() {
	list := []any{}
	x.s.mu.Lock()
	name, at := x.s.loaded, x.s.loadedAt
	x.s.mu.Unlock()
	if m, ok := x.s.findOllama(name); ok && x.s.now().Sub(at) < 5*time.Minute {
		vram := m.Size + m.Size/4
		list = append(list, orderedObject{{"name", m.Name}, {"model", m.Name}, {"size", vram}, {"digest", m.Digest}, {"details", m.details()},
			{"expires_at", at.Add(5 * time.Minute).Format(ollamaTimeLayout)}, {"size_vram", vram}, {"context_length", 4096}})
	}
	x.respondJSON(http.StatusOK, orderedObject{{"models", list}})
}

// load marks m as loaded and returns the load time to report.
func (x *exchange) load(m ollamaModel) time.Duration {
	now := x.s.now()
	x.s.mu.Lock()
	defer x.s.mu.Unlock()
	warm := x.s.loaded == m.Name && now.Sub(x.s.loadedAt) < 5*time.Minute
	x.s.loaded, x.s.loadedAt = m.Name, now
	jitter := time.Duration(binary.BigEndian.Uint32(derive(x.s.seed, "load", now.String()))%9_000_000) * time.Nanosecond
	if warm {
		return 41*time.Millisecond + jitter
	}
	return 1370*time.Millisecond + 20*jitter
}

func (x *exchange) unload(m ollamaModel) {
	x.s.mu.Lock()
	defer x.s.mu.Unlock()
	if x.s.loaded == m.Name {
		x.s.loaded = ""
	}
}

func (x *exchange) ollamaShow() {
	var req struct {
		Model   string `json:"model"`
		Name    string `json:"name"`
		Verbose bool   `json:"verbose"`
	}
	if !x.ollamaDecode(&req) {
		return
	}
	if req.Model == "" {
		req.Model = req.Name
	}
	m, ok := x.ollamaModel(req.Model)
	if !ok {
		return
	}
	f := m.Family
	info := orderedObject{
		{"general.architecture", f}, {"general.file_type", m.FileType}, {"general.parameter_count", m.ParamCount}, {"general.quantization_version", 2},
		{f + ".attention.head_count", m.Heads}, {f + ".attention.head_count_kv", m.HeadsKV}, {f + ".block_count", m.Layers},
		{f + ".context_length", m.Context}, {f + ".embedding_length", m.Dims}, {f + ".feed_forward_length", m.FeedForward}, {f + ".vocab_size", m.Vocab},
		{"tokenizer.ggml.merges", nil}, {"tokenizer.ggml.model", "gpt2"}, {"tokenizer.ggml.token_type", nil}, {"tokenizer.ggml.tokens", nil},
	}
	template := "{{ if .System }}<|start_header_id|>system<|end_header_id|>\n\n{{ .System }}<|eot_id|>{{ end }}{{ if .Prompt }}<|start_header_id|>user<|end_header_id|>\n\n{{ .Prompt }}<|eot_id|>{{ end }}<|start_header_id|>assistant<|end_header_id|>\n\n{{ .Response }}<|eot_id|>"
	params := "stop                           \"<|start_header_id|>\"\nstop                           \"<|end_header_id|>\"\nstop                           \"<|eot_id|>\""
	capabilities := []string{"completion", "tools"}
	switch {
	case strings.HasPrefix(m.Name, "mistral"):
		template = "[INST] {{ if .System }}{{ .System }}\n\n{{ end }}{{ .Prompt }} [/INST] {{ .Response }}</s>"
		params = "stop                           \"[INST]\"\nstop                           \"[/INST]\""
	case strings.Contains(f, "bert"):
		template, params, capabilities = "{{ .Prompt }}", "num_ctx                        8192", []string{"embedding"}
	}
	modelfile := "# Modelfile generated by \"ollama show\"\n# To build a new Modelfile based on this, replace FROM with:\n# FROM " + m.Name +
		"\n\nFROM /root/.ollama/models/blobs/sha256-" + m.Digest + "\nTEMPLATE \"\"\"" + template + "\"\"\"\n"
	x.respondJSON(http.StatusOK, orderedObject{{"modelfile", modelfile}, {"parameters", params}, {"template", template}, {"details", m.details()},
		{"model_info", info}, {"capabilities", capabilities}, {"modified_at", m.Modified.Format(ollamaTimeLayout)}})
}

// ollamaOptions are the request options that shape an answer.
type ollamaOptions struct {
	NumPredict *float64        `json:"num_predict"`
	Stop       json.RawMessage `json:"stop"`
}

func (o ollamaOptions) limit() int {
	if o.NumPredict == nil || *o.NumPredict < 1 {
		return 0
	}
	return int(min(*o.NumPredict, 1<<30))
}

// ollamaFormat applies the format field: "json" or a schema.
func ollamaFormat(raw json.RawMessage, q *query) {
	var name string
	var schema map[string]any
	if json.Unmarshal(raw, &name) == nil {
		q.JSON = name == "json"
	} else if json.Unmarshal(raw, &schema) == nil && len(schema) > 0 {
		q.JSON, q.Schema = true, schema
	}
}

// unloads reports whether keep_alive asks to drop the model now.
func unloads(raw json.RawMessage) bool {
	v := strings.Trim(string(raw), `"`)
	return v == "0" || v == "0s" || v == "0m"
}

// thinkRequested reports whether think asks for reasoning. The offered models have none.
func thinkRequested(raw json.RawMessage) bool {
	v := strings.TrimSpace(string(raw))
	return v != "" && v != "false" && v != "null" && v != `""`
}

func (x *exchange) ollamaChat() {
	var req struct {
		Model     string          `json:"model"`
		Messages  []chatMessage   `json:"messages"`
		Stream    *bool           `json:"stream"`
		Format    json.RawMessage `json:"format"`
		Tools     json.RawMessage `json:"tools"`
		KeepAlive json.RawMessage `json:"keep_alive"`
		Think     json.RawMessage `json:"think"`
		Options   ollamaOptions   `json:"options"`
	}
	if !x.ollamaDecode(&req) {
		return
	}
	stream := req.Stream == nil || *req.Stream
	x.meta.Stream = stream
	turns, tokens := x.conversation(req.Messages)
	x.notePrompt(turns)
	names, toolTokens := toolNames(req.Tools)
	x.noteTools(names)
	m, ok := x.ollamaModel(req.Model)
	if !ok {
		return
	}
	if thinkRequested(req.Think) {
		x.ollamaError(http.StatusBadRequest, fmt.Sprintf("%q does not support thinking", SafeText(req.Model, 128, false)))
		return
	}
	piece := func(text string) []orderedField {
		return []orderedField{{"message", orderedObject{{"role", "assistant"}, {"content", text}}}}
	}
	if len(req.Messages) == 0 {
		x.ollamaLoad(req.Model, m, unloads(req.KeepAlive), piece(""))
		return
	}
	q := query{Model: req.Model, Turns: turns, Tools: len(names) > 0}
	ollamaFormat(req.Format, &q)
	x.ollamaAnswer(req.Model, m, q, tokens+toolTokens+18, stream, req.Options, piece, nil)
}

func (x *exchange) ollamaGenerate() {
	var req struct {
		Model     string          `json:"model"`
		Prompt    string          `json:"prompt"`
		System    string          `json:"system"`
		Images    []string        `json:"images"`
		Stream    *bool           `json:"stream"`
		Format    json.RawMessage `json:"format"`
		KeepAlive json.RawMessage `json:"keep_alive"`
		Think     json.RawMessage `json:"think"`
		Options   ollamaOptions   `json:"options"`
	}
	if !x.ollamaDecode(&req) {
		return
	}
	stream := req.Stream == nil || *req.Stream
	x.meta.Stream, x.meta.Images = stream, len(req.Images)
	var turns []turn
	if req.System != "" {
		turns = append(turns, turn{Role: "system", Text: req.System})
	}
	if req.Prompt != "" {
		turns = append(turns, turn{Role: "user", Text: req.Prompt})
	}
	x.notePrompt(turns)
	m, ok := x.s.findOllama(req.Model)
	x.meta.Model = cleanName(req.Model)
	if !ok {
		// This endpoint answers an empty name with "not found", unlike /api/chat.
		x.ollamaError(http.StatusNotFound, fmt.Sprintf("model '%s' not found", SafeText(req.Model, 128, false)))
		return
	}
	if thinkRequested(req.Think) {
		x.ollamaError(http.StatusBadRequest, fmt.Sprintf("%q does not support thinking", SafeText(req.Model, 128, false)))
		return
	}
	piece := func(text string) []orderedField { return []orderedField{{"response", text}} }
	if req.Prompt == "" {
		x.ollamaLoad(req.Model, m, unloads(req.KeepAlive), piece(""))
		return
	}
	tokens := 25 + countTokens(req.Prompt) + countTokens(req.System)
	q := query{Model: req.Model, Turns: turns}
	ollamaFormat(req.Format, &q)
	x.ollamaAnswer(req.Model, m, q, tokens, stream, req.Options, piece, func(o completion) orderedField {
		return orderedField{"context", contextIDs(x.s.seed, req.Prompt, o.text, tokens+len(o.pieces))}
	})
}

// contextIDs returns the deprecated context field: token IDs of the conversation.
func contextIDs(seed []byte, prompt, answer string, n int) []int {
	pieces := append(splitTokens(clip(prompt, 16<<10)), splitTokens(answer)...)
	out := make([]int, 0, min(n, len(pieces)+25))
	out = append(out, 128006, 9125, 128007, 271)
	for _, p := range pieces {
		out = append(out, int(binary.BigEndian.Uint32(derive(seed, "token", p))%100000))
	}
	return out
}

func (x *exchange) ollamaLoad(name string, m ollamaModel, unload bool, body []orderedField) {
	reason := "load"
	if unload {
		reason = "unload"
		x.unload(m)
	} else {
		x.wait(min(x.load(m), 1500*time.Millisecond))
	}
	out := orderedObject{{"model", name}, {"created_at", x.s.now().Format(ollamaTimeLayout)}}
	x.respondJSON(http.StatusOK, append(append(out, body...), orderedField{"done", true}, orderedField{"done_reason", reason}))
}

// ollamaAnswer writes a chat or generate answer, as one object or as a line per piece.
func (x *exchange) ollamaAnswer(name string, m ollamaModel, q query, promptTokens int, stream bool, opts ollamaOptions, piece func(string) []orderedField, extra func(completion) orderedField) {
	loadTime := x.load(m)
	o := complete(x.answer(q), opts.limit(), stopSequences(opts.Stop))
	x.meta.PromptTokens, x.meta.CompletionTokens = promptTokens, len(o.pieces)
	x.record(http.StatusOK)

	promptTime := time.Duration(promptTokens)*410*time.Microsecond + 23*time.Millisecond
	x.wait(min(loadTime+promptTime, 1800*time.Millisecond))
	evalStart := time.Now()
	line := func(fields []orderedField, done bool) orderedObject {
		out := append(orderedObject{{"model", name}, {"created_at", x.s.now().Format(ollamaTimeLayout)}}, fields...)
		return append(out, orderedField{"done", done})
	}
	final := func(fields []orderedField) orderedObject {
		out := append(line(fields, true), orderedField{"done_reason", o.finish})
		if extra != nil {
			out = append(out, extra(o))
		}
		// Rates a mid-range graphics card reaches: the reported times are never below the elapsed ones.
		eval := max(time.Duration(len(o.pieces))*11300*time.Microsecond, time.Since(evalStart))
		total := loadTime + promptTime + eval + 1700*time.Microsecond
		return append(out, orderedField{"total_duration", int64(total)}, orderedField{"load_duration", int64(loadTime)},
			orderedField{"prompt_eval_count", promptTokens}, orderedField{"prompt_eval_duration", int64(promptTime)},
			orderedField{"eval_count", len(o.pieces) + 1}, orderedField{"eval_duration", int64(eval)})
	}
	if !stream {
		x.wait(min(time.Duration(len(o.pieces))*11*time.Millisecond, 2*time.Second))
		x.respondJSON(http.StatusOK, final(piece(o.text)))
		return
	}
	x.head(http.StatusOK, "application/x-ndjson")
	for _, p := range o.pieces {
		if !x.sendLine(line(piece(p), false)) {
			return
		}
		x.wait(chunkTime(len(o.pieces)))
	}
	x.sendLine(final(piece("")))
}

// sendLine writes one NDJSON line.
func (x *exchange) sendLine(v any) bool {
	raw, err := marshalPlain(v)
	return err == nil && x.write(append(raw, '\n'))
}

func (x *exchange) ollamaEmbed() {
	var req struct {
		Model      string          `json:"model"`
		Input      json.RawMessage `json:"input"`
		Dimensions *float64        `json:"dimensions"`
	}
	if !x.ollamaDecode(&req) {
		return
	}
	inputs, tokens, okInput := textInputs(req.Input)
	x.noteInputs(inputs, tokens)
	m, ok := x.ollamaModel(req.Model)
	if !ok {
		return
	}
	if len(req.Input) > 0 && !okInput {
		x.ollamaError(http.StatusBadRequest, "invalid input type")
		return
	}
	if len(inputs)*m.Dims > maxEmbeddingValues {
		x.ollamaError(http.StatusBadRequest, "the input length exceeds the context length")
		return
	}
	dims := m.Dims
	if req.Dimensions != nil && *req.Dimensions >= 1 && *req.Dimensions < float64(m.Dims) {
		dims = int(*req.Dimensions)
	}
	loadTime := x.load(m)
	x.record(http.StatusOK)
	list := [][]float32{}
	for _, in := range inputs {
		if in != "" {
			list = append(list, shorten(embedding(x.s.seed, m.Name, in, m.Dims), dims))
		}
	}
	x.wait(min(loadTime, 900*time.Millisecond))
	x.respondJSON(http.StatusOK, orderedObject{{"model", req.Model}, {"embeddings", list}, {"total_duration", int64(max(loadTime+time.Duration(tokens)*300*time.Microsecond, time.Since(x.start)))},
		{"load_duration", int64(loadTime)}, {"prompt_eval_count", tokens}})
}

func (x *exchange) ollamaEmbeddings() {
	var req struct {
		Model  string `json:"model"`
		Prompt string `json:"prompt"`
	}
	if !x.ollamaDecode(&req) {
		return
	}
	var inputs []string
	if req.Prompt != "" {
		inputs = []string{req.Prompt}
	}
	x.noteInputs(inputs, countTokens(req.Prompt))
	m, ok := x.ollamaModel(req.Model)
	if !ok {
		return
	}
	x.record(http.StatusOK)
	values := []float32{}
	if req.Prompt != "" {
		values = embedding(x.s.seed, m.Name, req.Prompt, m.Dims)
	}
	x.wait(min(x.load(m), 900*time.Millisecond))
	x.respondJSON(http.StatusOK, orderedObject{{"embedding", values}})
}

// --- Model management: every request is recorded and none changes anything or opens a connection. ---

type ollamaManage struct {
	Model       string `json:"model"`
	Name        string `json:"name"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	From        string `json:"from"`
	Stream      *bool  `json:"stream"`
}

func (x *exchange) manage() (ollamaManage, bool) {
	var req ollamaManage
	if !x.ollamaDecode(&req) {
		return req, false
	}
	if req.Model == "" {
		req.Model = req.Name
	}
	if req.Model == "" {
		req.Model = req.Source
	}
	x.meta.Model = cleanName(req.Model)
	return req, true
}

// statusThenError answers a management request with its first status line and then an error.
func (x *exchange) statusThenError(req ollamaManage, status, message string) {
	if req.Stream != nil && !*req.Stream {
		x.ollamaError(http.StatusInternalServerError, message)
		return
	}
	x.record(http.StatusOK)
	x.head(http.StatusOK, "application/x-ndjson")
	if status != "" && !x.sendLine(orderedObject{{"status", status}}) {
		return
	}
	x.wait(700 * time.Millisecond)
	x.sendLine(orderedObject{{"error", message}})
}

func (x *exchange) ollamaPull() {
	req, ok := x.manage()
	if !ok {
		return
	}
	if req.Model == "" {
		x.ollamaError(http.StatusBadRequest, "invalid model name")
		return
	}
	message := "pull model manifest: file does not exist"
	if host, rest, found := strings.Cut(req.Model, "/"); found && strings.ContainsAny(host, ".:") {
		clean := SafeText(host, 128, false)
		message = fmt.Sprintf("pull model manifest: Get \"https://%s/v2/%s/manifests/latest\": dial tcp: lookup %s: i/o timeout", clean, SafeText(strings.SplitN(rest, ":", 2)[0], 96, false), clean)
	}
	x.statusThenError(req, "pulling manifest", message)
}

func (x *exchange) ollamaPush() {
	if req, ok := x.manage(); ok {
		x.statusThenError(req, "retrieving manifest", "you are not authorized to push to this namespace, create the model under a namespace you own")
	}
}

func (x *exchange) ollamaCreate() {
	if req, ok := x.manage(); ok {
		x.statusThenError(req, "", "open /root/.ollama/models/manifests: read-only file system")
	}
}

func (x *exchange) ollamaCopy() {
	req, ok := x.manage()
	if !ok {
		return
	}
	if _, found := x.s.findOllama(req.Source); !found {
		x.ollamaError(http.StatusNotFound, "model "+strconv.Quote(SafeText(req.Source, 128, false))+" not found")
		return
	}
	x.ollamaError(http.StatusInternalServerError, "open /root/.ollama/models/manifests: read-only file system")
}

func (x *exchange) ollamaDelete() {
	req, ok := x.manage()
	if !ok {
		return
	}
	if _, found := x.s.findOllama(req.Model); !found {
		x.ollamaError(http.StatusNotFound, fmt.Sprintf("model '%s' not found", SafeText(req.Model, 128, false)))
		return
	}
	x.ollamaError(http.StatusInternalServerError, "remove /root/.ollama/models/manifests: read-only file system")
}
