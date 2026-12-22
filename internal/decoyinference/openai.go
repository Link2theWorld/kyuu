package decoyinference

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	crand "crypto/rand"
)

const (
	limitRequests = 5000
	limitTokens   = 800000
	maxChoices    = 128
	maxEmbeddings = 2048
	// maxEmbeddingValues bounds the numbers in one embeddings response (about 5 MB of JSON).
	maxEmbeddingValues = 400000
	// imageTokens is the cost of one image at the default detail.
	imageTokens = 765
)

func (x *exchange) openAIHeaders(h http.Header) {
	h.Set("X-Request-Id", "req_"+randomHex(32))
	h.Set("Openai-Version", "2020-10-01")
	h.Set("Openai-Organization", "org-"+base62Of(derive(x.s.seed, "organization"), 24))
	h.Set("Openai-Processing-Ms", strconv.FormatInt(max(time.Since(x.start).Milliseconds(), 4), 10))
	h.Set("Access-Control-Expose-Headers", "X-Request-ID")
	h.Set("X-Content-Type-Options", "nosniff")
	if x.match.Answerable() && x.req.Method == http.MethodPost {
		used := rateBurst - x.rateLeft
		h.Set("X-Ratelimit-Limit-Requests", strconv.Itoa(limitRequests))
		h.Set("X-Ratelimit-Limit-Tokens", strconv.Itoa(limitTokens))
		h.Set("X-Ratelimit-Remaining-Requests", strconv.Itoa(limitRequests-used))
		h.Set("X-Ratelimit-Remaining-Tokens", strconv.Itoa(max(limitTokens-x.meta.PromptTokens-16, 0)))
		h.Set("X-Ratelimit-Reset-Requests", strconv.Itoa(used*12)+"ms")
		h.Set("X-Ratelimit-Reset-Tokens", strconv.Itoa((x.meta.PromptTokens+16)*60000/limitTokens)+"ms")
	}
}

func base62Of(b []byte, n int) string {
	out := make([]byte, n)
	for i := range out {
		out[i] = base62[int(b[i%len(b)])%len(base62)]
	}
	return string(out)
}

// apiError writes an error in the shape of the OpenAI API. param and code are nil or a string.
func (x *exchange) apiError(status int, message, typ string, param, code any) {
	if x.proto == protoOllamaCompat {
		// Ollama derives the type from the status and sends no code.
		switch status {
		case http.StatusBadRequest:
			typ = "invalid_request_error"
		case http.StatusNotFound:
			typ = "not_found_error"
		default:
			typ = "api_error"
		}
		param, code = nil, nil
	}
	x.respondJSON(status, orderedObject{{"error", orderedObject{{"message", message}, {"type", typ}, {"param", param}, {"code", code}}}})
}

func (x *exchange) badRequest(message string, param, code any) {
	x.apiError(http.StatusBadRequest, message, "invalid_request_error", param, code)
}

// serveOpenAI answers a request that needs an issued key.
func (x *exchange) serveOpenAI() {
	if !x.match.Answerable() {
		key := presentedForError(x.req)
		if key == "" {
			x.apiError(http.StatusUnauthorized, "You didn't provide an API key. You need to provide your API key in an Authorization header using Bearer auth (i.e. Authorization: Bearer YOUR_KEY).", "invalid_request_error", nil, nil)
			return
		}
		x.apiError(http.StatusUnauthorized, "Incorrect API key provided: "+maskKey(key)+".", "invalid_request_error", nil, "invalid_api_key")
		return
	}
	x.serveAPI()
}

func (x *exchange) serveOllamaCompat() { x.serveAPI() }

// serveAPI routes the endpoints shared by the OpenAI API and Ollama's compatible API.
func (x *exchange) serveAPI() {
	path := strings.TrimRight(x.req.URL.Path, "/")
	path = strings.TrimPrefix(path, "/v1")
	var handler func()
	switch path {
	case "/chat/completions":
		handler = x.chatCompletions
	case "/completions":
		handler = x.completions
	case "/embeddings":
		handler = x.embeddings
	case "/responses":
		handler = x.responses
	case "/models":
		if x.get() {
			x.listModels()
		}
		return
	}
	if id, ok := strings.CutPrefix(path, "/models/"); ok && handler == nil {
		if x.get() {
			x.getModel(id)
		}
		return
	}
	if handler == nil {
		x.unknown = true
		release, _ := x.readBody()
		defer release()
		if x.proto == protoOllamaCompat {
			x.respond(http.StatusNotFound, "text/plain", []byte("404 page not found"))
			return
		}
		x.apiError(http.StatusNotFound, fmt.Sprintf("Invalid URL (%s %s)", SafeText(x.req.Method, 16, false), SafeText(x.req.URL.Path, 256, false)), "invalid_request_error", nil, nil)
		return
	}
	if x.req.Method != http.MethodPost {
		x.methodNotAllowed(http.MethodPost)
		return
	}
	release, err := x.readBody()
	defer release()
	switch {
	case errors.Is(err, errBodyTooLarge):
		// The body holds more text than any context window, so this is the error of the real server.
		x.contextExceeded(128000, int(max(x.req.ContentLength, x.s.decoy.MaxRequestBytes)/4), "messages")
	case err != nil:
		x.badRequest("We could not parse the JSON body of your request.", nil, nil)
	default:
		handler()
	}
}

func (x *exchange) get() bool {
	if x.req.Method == http.MethodGet || x.req.Method == http.MethodHead {
		return true
	}
	x.methodNotAllowed(http.MethodGet)
	return false
}

func (x *exchange) methodNotAllowed(want string) {
	if x.proto != protoOpenAI {
		x.respond(http.StatusMethodNotAllowed, "text/plain", []byte("405 method not allowed"))
		return
	}
	x.apiError(http.StatusMethodNotAllowed, fmt.Sprintf("Not allowed to %s on %s. (HINT: Perhaps you meant to make a %s request)", SafeText(x.req.Method, 16, false), SafeText(x.req.URL.Path, 256, false), want), "invalid_request_error", nil, "method_not_supported")
}

func presentedForError(req *http.Request) string {
	auth := strings.TrimSpace(req.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	for _, h := range []string{"Api-Key", "X-Api-Key"} {
		if v := strings.TrimSpace(req.Header.Get(h)); v != "" {
			return v
		}
	}
	return auth
}

// maskKey shows the first eight and last four characters, as the real error does.
func maskKey(key string) string {
	key = SafeText(clip(key, 200), 0, false)
	r := []rune(key)
	if len(r) <= 12 {
		if len(r) <= 4 {
			return strings.Repeat("*", len(r))
		}
		return string(r[:2]) + strings.Repeat("*", len(r)-4) + string(r[len(r)-2:])
	}
	return string(r[:8]) + strings.Repeat("*", len(r)-12) + string(r[len(r)-4:])
}

// decode parses the body into v and answers the request itself when that fails.
func (x *exchange) decode(v any) bool {
	err := json.Unmarshal(x.body, v)
	if err == nil {
		return true
	}
	var typeErr *json.UnmarshalTypeError
	if x.proto == protoOllamaCompat {
		x.badRequest(goJSONError(err, x.body), nil, nil)
		return false
	}
	if errors.As(err, &typeErr) && typeErr.Field != "" {
		x.badRequest(fmt.Sprintf("Invalid type for '%s': expected %s, but got %s instead.", SafeText(typeErr.Field, 64, false), jsonTypeName(typeErr.Type), valueTypeName(typeErr.Value)), SafeText(typeErr.Field, 64, false), "invalid_type")
		return false
	}
	x.badRequest("We could not parse the JSON body of your request.", nil, nil)
	return false
}

func jsonTypeName(t reflect.Type) string {
	switch t.Kind() {
	case reflect.Bool:
		return "a boolean"
	case reflect.String:
		return "a string"
	case reflect.Slice:
		return "an array of objects"
	case reflect.Float64:
		return "a number"
	default:
		return "an object"
	}
}

func valueTypeName(v string) string {
	v, _, _ = strings.Cut(v, " ")
	switch v {
	case "bool":
		return "a boolean"
	case "string":
		return "a string"
	case "number":
		return "an integer"
	case "array":
		return "an array"
	default:
		return "an object"
	}
}

// goJSONError is the message a Go server returns for a body it cannot decode.
func goJSONError(err error, body []byte) string {
	if len(body) == 0 {
		return "missing request body"
	}
	msg := err.Error()
	if msg == "unexpected end of JSON input" {
		return "unexpected EOF"
	}
	return SafeText(msg, 200, false)
}

// --- Models ---

func (x *exchange) listModels() {
	data := []any{}
	if x.proto == protoOllamaCompat {
		for _, m := range x.s.ollama {
			data = append(data, orderedObject{{"id", m.Name}, {"object", "model"}, {"created", m.Modified.Unix()}, {"owned_by", "library"}})
		}
	} else {
		for _, m := range x.s.openAI {
			data = append(data, openAIModelObject(m))
		}
	}
	x.respondJSON(http.StatusOK, orderedObject{{"object", "list"}, {"data", data}})
}

func openAIModelObject(m openAIModel) orderedObject {
	return orderedObject{{"id", m.ID}, {"object", "model"}, {"created", m.Created}, {"owned_by", "system"}}
}

func (x *exchange) getModel(id string) {
	x.meta.Model = cleanName(id)
	if x.proto == protoOllamaCompat {
		if m, ok := x.s.findOllama(id); ok {
			x.respondJSON(http.StatusOK, orderedObject{{"id", id}, {"object", "model"}, {"created", m.Modified.Unix()}, {"owned_by", "library"}})
			return
		}
		x.modelNotFound(id)
		return
	}
	if m, ok := x.s.findOpenAI(id); ok {
		x.respondJSON(http.StatusOK, openAIModelObject(m))
		return
	}
	x.apiError(http.StatusNotFound, fmt.Sprintf("The model '%s' does not exist", SafeText(id, 128, false)), "invalid_request_error", "model", "model_not_found")
}

func (s *Service) findOpenAI(id string) (openAIModel, bool) {
	for _, m := range s.openAI {
		if m.ID == id || (m.Snapshot != "" && m.Snapshot == id) {
			return m, true
		}
	}
	return openAIModel{}, false
}

func (x *exchange) modelNotFound(id string) {
	if x.proto == protoOllamaCompat {
		x.apiError(http.StatusNotFound, fmt.Sprintf("model '%s' not found", SafeText(id, 128, false)), "", nil, nil)
		return
	}
	x.apiError(http.StatusNotFound, fmt.Sprintf("The model `%s` does not exist or you do not have access to it.", SafeText(id, 128, false)), "invalid_request_error", nil, "model_not_found")
}

// modelInfo is what the endpoints need to know about the requested model.
type modelInfo struct {
	name    string // name written into the answer
	kind    modelKind
	context int
	dims    int
}

// model resolves the requested model or answers the request with the matching error.
func (x *exchange) model(id string) (modelInfo, bool) {
	x.meta.Model = cleanName(id)
	if id == "" {
		if x.proto == protoOllamaCompat {
			x.badRequest("model is required", nil, nil)
		} else {
			x.badRequest("you must provide a model parameter", nil, nil)
		}
		return modelInfo{}, false
	}
	if x.proto == protoOllamaCompat {
		m, ok := x.s.findOllama(id)
		if !ok {
			x.modelNotFound(id)
			return modelInfo{}, false
		}
		return modelInfo{name: id, context: m.Context, dims: m.Dims}, true
	}
	m, ok := x.s.findOpenAI(id)
	if !ok {
		x.modelNotFound(id)
		return modelInfo{}, false
	}
	name := m.ID
	if m.Snapshot != "" {
		name = m.Snapshot
	}
	return modelInfo{name: name, kind: m.Kind, context: m.Context, dims: m.Dims}, true
}

// --- Chat completions ---

type chatRequest struct {
	Model               string          `json:"model"`
	Messages            []chatMessage   `json:"messages"`
	Stream              bool            `json:"stream"`
	StreamOptions       *streamOptions  `json:"stream_options"`
	MaxTokens           *float64        `json:"max_tokens"`
	MaxCompletionTokens *float64        `json:"max_completion_tokens"`
	N                   *float64        `json:"n"`
	Stop                json.RawMessage `json:"stop"`
	Tools               json.RawMessage `json:"tools"`
	Functions           json.RawMessage `json:"functions"`
	ResponseFormat      *responseFormat `json:"response_format"`
}

type streamOptions struct {
	IncludeUsage       bool  `json:"include_usage"`
	IncludeObfuscation *bool `json:"include_obfuscation"`
}

type responseFormat struct {
	Type       string `json:"type"`
	JSONSchema *struct {
		Schema any `json:"schema"`
	} `json:"json_schema"`
	Schema any `json:"schema"` // responses API: text.format
}

func (f *responseFormat) apply(q *query) {
	if f == nil {
		return
	}
	switch f.Type {
	case "json_object":
		q.JSON = true
	case "json_schema":
		q.JSON, q.Schema = true, f.Schema
		if f.JSONSchema != nil {
			q.Schema = f.JSONSchema.Schema
		}
	}
}

type chatMessage struct {
	Role      string          `json:"role"`
	Content   json.RawMessage `json:"content"`
	ToolCalls []struct {
		Function struct {
			Name      string `json:"name"`
			Arguments any    `json:"arguments"`
		} `json:"function"`
	} `json:"tool_calls"`
}

// contentText returns the text of a message content: a string or a list of parts.
func contentText(raw json.RawMessage) (text string, images int) {
	if len(raw) == 0 {
		return "", 0
	}
	if json.Unmarshal(raw, &text) == nil {
		return text, 0
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &parts) != nil {
		return "", 0
	}
	var b strings.Builder
	for _, p := range parts {
		switch p.Type {
		case "image_url", "input_image", "image":
			images++
		default:
			if p.Text != "" && b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(p.Text)
		}
	}
	return b.String(), images
}

// conversation turns messages into turns with a token estimate: three tokens per message, one per role, and
// three to start the answer.
func (x *exchange) conversation(messages []chatMessage) (turns []turn, tokens int) {
	tokens = 3
	for _, m := range messages {
		text, images := contentText(m.Content)
		x.meta.Images += images
		for _, c := range m.ToolCalls {
			args, isText := c.Function.Arguments.(string)
			if !isText && c.Function.Arguments != nil {
				raw, _ := json.Marshal(c.Function.Arguments)
				args = string(raw)
			}
			text += "\n" + c.Function.Name + " " + args
		}
		turns = append(turns, turn{Role: m.Role, Text: strings.TrimPrefix(text, "\n")})
		tokens += 4 + countTokens(text) + images*imageTokens
	}
	return turns, tokens
}

// toolNames reads the names of offered tools in the chat, responses, and Ollama forms.
func toolNames(raws ...json.RawMessage) (names []string, tokens int) {
	for _, raw := range raws {
		var tools []struct {
			Type     string `json:"type"`
			Name     string `json:"name"`
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		}
		if len(raw) == 0 || json.Unmarshal(raw, &tools) != nil {
			continue
		}
		for _, t := range tools {
			name := t.Function.Name
			if name == "" {
				name = t.Name
			}
			if name == "" {
				name = t.Type
			}
			names = append(names, name)
		}
		if len(tools) > 0 {
			tokens += countTokens(string(raw))*3/5 + 9
		}
	}
	return names, tokens
}

var chatRoles = map[string]bool{"system": true, "assistant": true, "user": true, "function": true, "tool": true, "developer": true}

func (x *exchange) chatCompletions() {
	var req chatRequest
	if !x.decode(&req) {
		return
	}
	x.meta.Stream = req.Stream
	turns, promptTokens := x.conversation(req.Messages)
	x.notePrompt(turns)
	names, toolTokens := toolNames(req.Tools, req.Functions)
	x.noteTools(names)
	promptTokens += toolTokens
	x.meta.PromptTokens = promptTokens

	m, ok := x.model(req.Model)
	if !ok {
		return
	}
	if x.proto == protoOpenAI {
		if m.kind != kindChat {
			x.apiError(http.StatusNotFound, "This is not a chat model and thus not supported in the v1/chat/completions endpoint. Did you mean to use v1/completions?", "invalid_request_error", "model", nil)
			return
		}
		if req.Messages == nil {
			x.badRequest("Missing required parameter: 'messages'.", "messages", "missing_required_parameter")
			return
		}
		if len(req.Messages) == 0 {
			x.badRequest("Invalid 'messages': empty array. Expected an array with minimum length 1, but got an empty array instead.", "messages", "empty_array")
			return
		}
		for i, msg := range req.Messages {
			if !chatRoles[msg.Role] {
				param := fmt.Sprintf("messages[%d].role", i)
				if msg.Role == "" {
					x.badRequest("Missing required parameter: '"+param+"'.", param, "missing_required_parameter")
				} else {
					x.badRequest(fmt.Sprintf("Invalid value: '%s'. Supported values are: 'system', 'assistant', 'user', 'function', 'tool', and 'developer'.", SafeText(msg.Role, 64, false)), param, "invalid_value")
				}
				return
			}
		}
	} else if len(req.Messages) == 0 {
		x.badRequest("[] is too short - 'messages'", nil, nil)
		return
	}
	n, okN := x.choices(req.N)
	if !okN {
		return
	}
	limit, okLimit := x.maxTokens(req.MaxTokens, "max_tokens")
	if !okLimit {
		return
	}
	if req.MaxCompletionTokens != nil {
		if limit, okLimit = x.maxTokens(req.MaxCompletionTokens, "max_completion_tokens"); !okLimit {
			return
		}
	}
	if promptTokens > m.context {
		x.contextExceeded(m.context, promptTokens, "messages")
		return
	}

	q := query{Model: req.Model, Turns: turns, Tools: len(names) > 0}
	req.ResponseFormat.apply(&q)
	q.Digest = q.digest()
	stops := stopSequences(req.Stop)
	outs := make([]completion, n)
	total := 0
	for i := range outs {
		q.Choice = i
		outs[i] = complete(x.answer(q), limit, stops)
		total += len(outs[i].pieces)
	}
	x.meta.CompletionTokens = total
	x.record(http.StatusOK)

	id, created := "chatcmpl-"+randomBase62(29), x.s.now().Unix()
	if x.proto == protoOllamaCompat {
		id = "chatcmpl-" + crand.Text()
	}
	usage := x.usage(promptTokens, total)
	if !req.Stream {
		x.wait(thinkTime(promptTokens, total) - time.Since(x.start))
		list := make([]any, 0, n)
		for i, o := range outs {
			message := orderedObject{{"role", "assistant"}, {"content", o.text}}
			choice := orderedObject{{"index", i}}
			if x.proto == protoOpenAI {
				message = append(message, orderedField{"refusal", nil}, orderedField{"annotations", []any{}})
				choice = append(choice, orderedField{"message", message}, orderedField{"logprobs", nil})
			} else {
				choice = append(choice, orderedField{"message", message})
			}
			list = append(list, append(choice, orderedField{"finish_reason", o.finish}))
		}
		out := orderedObject{{"id", id}, {"object", "chat.completion"}, {"created", created}, {"model", m.name}}
		if x.proto == protoOpenAI {
			out = append(out, orderedField{"choices", list}, orderedField{"usage", usage}, orderedField{"service_tier", "default"}, orderedField{"system_fingerprint", x.fingerprint(m.name)})
		} else {
			out = append(out, orderedField{"system_fingerprint", "fp_ollama"}, orderedField{"choices", list}, orderedField{"usage", usage})
		}
		x.respondJSON(http.StatusOK, out)
		return
	}

	x.wait(min(thinkTime(promptTokens, 0), 900*time.Millisecond) - time.Since(x.start))
	st := x.newChatStream(id, created, m.name, req.StreamOptions)
	for i, o := range outs {
		if x.proto == protoOpenAI && !st.send(i, orderedObject{{"role", "assistant"}, {"content", ""}, {"refusal", nil}}, nil) {
			return
		}
		pause := chunkTime(total)
		for j, p := range o.pieces {
			delta := orderedObject{{"content", p}}
			if x.proto == protoOllamaCompat && j == 0 {
				delta = orderedObject{{"role", "assistant"}, {"content", p}}
			}
			if !st.send(i, delta, nil) {
				return
			}
			x.wait(pause)
		}
		last := orderedObject{}
		if x.proto == protoOllamaCompat {
			last = orderedObject{{"content", ""}}
		}
		if !st.send(i, last, o.finish) {
			return
		}
	}
	if st.usage && !st.event([]any{}, usage) {
		return
	}
	x.write([]byte("data: [DONE]\n\n"))
}

// chatStream writes chat.completion.chunk events.
type chatStream struct {
	x         *exchange
	id        string
	created   int64
	model     string
	usage     bool
	obfuscate bool
}

func (x *exchange) newChatStream(id string, created int64, model string, opts *streamOptions) *chatStream {
	st := &chatStream{x: x, id: id, created: created, model: model, obfuscate: x.proto == protoOpenAI}
	if opts != nil {
		st.usage = opts.IncludeUsage
		if opts.IncludeObfuscation != nil && !*opts.IncludeObfuscation {
			st.obfuscate = false
		}
	}
	x.streamHead()
	return st
}

func (x *exchange) streamHead() {
	h := x.w.Header()
	h.Set("Cache-Control", "no-cache")
	contentType := "text/event-stream; charset=utf-8"
	if x.proto == protoOllamaCompat {
		contentType = "text/event-stream"
	}
	x.head(http.StatusOK, contentType)
}

func (st *chatStream) send(index int, delta orderedObject, finish any) bool {
	choice := orderedObject{{"index", index}, {"delta", delta}}
	if st.x.proto == protoOpenAI {
		choice = append(choice, orderedField{"logprobs", nil})
	}
	return st.event([]any{append(choice, orderedField{"finish_reason", finish})}, nil)
}

func (st *chatStream) event(choices []any, usage any) bool {
	out := orderedObject{{"id", st.id}, {"object", "chat.completion.chunk"}, {"created", st.created}, {"model", st.model}}
	if st.x.proto == protoOpenAI {
		out = append(out, orderedField{"service_tier", "default"}, orderedField{"system_fingerprint", st.x.fingerprint(st.model)}, orderedField{"choices", choices})
		if st.usage {
			out = append(out, orderedField{"usage", usage})
		}
		if st.obfuscate {
			// Random padding that hides the length of the text in an encrypted stream.
			raw, _ := marshalPlain(choices)
			out = append(out, orderedField{"obfuscation", randomBase62(2 + (16-len(raw)%16)%16)})
		}
	} else {
		out = append(out, orderedField{"system_fingerprint", "fp_ollama"}, orderedField{"choices", choices})
		if usage != nil {
			out = append(out, orderedField{"usage", usage})
		}
	}
	return st.x.sendEvent("", out)
}

// sendEvent writes one server-sent event.
func (x *exchange) sendEvent(name string, v any) bool {
	raw, err := marshalPlain(v)
	if err != nil {
		return false
	}
	buf := make([]byte, 0, len(raw)+len(name)+16)
	if name != "" {
		buf = append(append(append(buf, "event: "...), name...), '\n')
	}
	buf = append(append(append(buf, "data: "...), raw...), "\n\n"...)
	return x.write(buf)
}

func (x *exchange) usage(prompt, completed int) orderedObject {
	out := orderedObject{{"prompt_tokens", prompt}, {"completion_tokens", completed}, {"total_tokens", prompt + completed}}
	if x.proto == protoOpenAI {
		out = append(out,
			orderedField{"prompt_tokens_details", orderedObject{{"cached_tokens", 0}, {"audio_tokens", 0}}},
			orderedField{"completion_tokens_details", orderedObject{{"reasoning_tokens", 0}, {"audio_tokens", 0}, {"accepted_prediction_tokens", 0}, {"rejected_prediction_tokens", 0}}})
	}
	return out
}

func (x *exchange) fingerprint(model string) string {
	return "fp_" + hex.EncodeToString(derive(x.s.seed, "fingerprint", model))[:10]
}

func (x *exchange) contextExceeded(limit, got int, param string) {
	x.badRequest(fmt.Sprintf("This model's maximum context length is %d tokens. However, your messages resulted in %d tokens. Please reduce the length of the messages.", limit, got), param, "context_length_exceeded")
}

func (x *exchange) choices(n *float64) (int, bool) {
	if n == nil || x.proto == protoOllamaCompat {
		return 1, true
	}
	switch {
	case *n < 1:
		x.badRequest(fmt.Sprintf("Invalid 'n': integer below minimum value. Expected a value >= 1, but got %s instead.", formatNumber(*n)), "n", "integer_below_min_value")
	case *n > maxChoices:
		x.badRequest(fmt.Sprintf("Invalid 'n': integer above maximum value. Expected a value <= %d, but got %s instead.", maxChoices, formatNumber(*n)), "n", "integer_above_max_value")
	default:
		return int(*n), true
	}
	return 0, false
}

// maxTokens returns the output limit (0 for none).
func (x *exchange) maxTokens(v *float64, param string) (int, bool) {
	if v == nil {
		return 0, true
	}
	if *v < 1 {
		if x.proto == protoOllamaCompat {
			return 0, true
		}
		x.badRequest(fmt.Sprintf("Invalid '%s': integer below minimum value. Expected a value >= 1, but got %s instead.", param, formatNumber(*v)), param, "integer_below_min_value")
		return 0, false
	}
	return int(min(*v, 1<<30)), true
}

func formatNumber(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

func stopSequences(raw json.RawMessage) []string {
	var one string
	if json.Unmarshal(raw, &one) == nil && one != "" {
		return []string{one}
	}
	var many []string
	_ = json.Unmarshal(raw, &many)
	return many[:min(len(many), 4)]
}

// completion is an answer after stop sequences and the output limit.
type completion struct {
	text   string
	pieces []string
	finish string
}

func complete(text string, limit int, stops []string) completion {
	for _, s := range stops {
		if i := strings.Index(text, s); s != "" && i >= 0 {
			text = text[:i]
		}
	}
	c := completion{text: text, pieces: splitTokens(text), finish: "stop"}
	if limit > 0 && len(c.pieces) > limit {
		c.pieces = c.pieces[:limit]
		c.text, c.finish = strings.Join(c.pieces, ""), "length"
	}
	return c
}

// --- Completions ---

type completionRequest struct {
	Model         string          `json:"model"`
	Prompt        json.RawMessage `json:"prompt"`
	Stream        bool            `json:"stream"`
	StreamOptions *streamOptions  `json:"stream_options"`
	MaxTokens     *float64        `json:"max_tokens"`
	N             *float64        `json:"n"`
	Stop          json.RawMessage `json:"stop"`
}

// textInputs reads a string, a list of strings, or token arrays.
func textInputs(raw json.RawMessage) (texts []string, tokens int, ok bool) {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}, countTokens(one), true
	}
	if json.Unmarshal(raw, &texts) == nil {
		for _, t := range texts {
			tokens += countTokens(t)
		}
		return texts, tokens, true
	}
	var ids []int64
	if json.Unmarshal(raw, &ids) == nil {
		return []string{fmt.Sprint(ids)}, len(ids), true
	}
	var lists [][]int64
	if json.Unmarshal(raw, &lists) == nil {
		for _, l := range lists {
			texts = append(texts, fmt.Sprint(l))
			tokens += len(l)
		}
		return texts, tokens, true
	}
	return nil, 0, false
}

func (x *exchange) completions() {
	var req completionRequest
	if !x.decode(&req) {
		return
	}
	x.meta.Stream = req.Stream
	prompts, promptTokens, okPrompt := textInputs(req.Prompt)
	turns := make([]turn, 0, len(prompts))
	for _, p := range prompts {
		turns = append(turns, turn{Role: "user", Text: p})
	}
	x.notePrompt(turns)
	x.meta.PromptTokens = promptTokens
	m, ok := x.model(req.Model)
	if !ok {
		return
	}
	if x.proto == protoOpenAI && m.kind != kindCompletion {
		x.apiError(http.StatusNotFound, "This is a chat model and not supported in the v1/completions endpoint. Did you mean to use v1/chat/completions?", "invalid_request_error", "model", nil)
		return
	}
	if !okPrompt || len(prompts) == 0 || len(prompts) > maxChoices {
		x.badRequest("Invalid type for 'prompt': expected one of a string, array of strings, array of integers, or array of integer arrays.", "prompt", "invalid_type")
		return
	}
	n, okN := x.choices(req.N)
	if !okN {
		return
	}
	n = min(n, maxChoices/len(prompts))
	limit, okLimit := x.maxTokens(req.MaxTokens, "max_tokens")
	if !okLimit {
		return
	}
	if limit == 0 && x.proto == protoOpenAI {
		limit = 16 // the endpoint's default
	}
	if promptTokens > m.context {
		x.contextExceeded(m.context, promptTokens, "prompt")
		return
	}
	stops := stopSequences(req.Stop)
	var outs []completion
	total := 0
	for _, p := range prompts {
		for i := 0; i < n; i++ {
			o := complete(x.answer(query{Model: req.Model, Turns: []turn{{Role: "user", Text: p}}, Choice: i}), limit, stops)
			total += len(o.pieces)
			outs = append(outs, o)
		}
	}
	x.meta.CompletionTokens = total
	x.record(http.StatusOK)

	id, created := "cmpl-"+randomBase62(29), x.s.now().Unix()
	head := func(choices []any) orderedObject {
		out := orderedObject{{"id", id}, {"object", "text_completion"}, {"created", created}}
		if x.proto == protoOllamaCompat {
			return append(out, orderedField{"model", m.name}, orderedField{"system_fingerprint", "fp_ollama"}, orderedField{"choices", choices})
		}
		return append(out, orderedField{"model", m.name + ":20230824-v2"}, orderedField{"choices", choices})
	}
	choice := func(index int, text string, finish any) orderedObject {
		if x.proto == protoOllamaCompat {
			return orderedObject{{"text", text}, {"index", index}, {"finish_reason", finish}}
		}
		return orderedObject{{"text", text}, {"index", index}, {"logprobs", nil}, {"finish_reason", finish}}
	}
	usage := orderedObject{{"prompt_tokens", promptTokens}, {"completion_tokens", total}, {"total_tokens", promptTokens + total}}
	if !req.Stream {
		x.wait(thinkTime(promptTokens, total) - time.Since(x.start))
		list := make([]any, 0, len(outs))
		for i, o := range outs {
			list = append(list, choice(i, o.text, o.finish))
		}
		x.respondJSON(http.StatusOK, append(head(list), orderedField{"usage", usage}))
		return
	}
	x.wait(min(thinkTime(promptTokens, 0), 900*time.Millisecond) - time.Since(x.start))
	x.streamHead()
	for i, o := range outs {
		for _, p := range o.pieces {
			if !x.sendEvent("", head([]any{choice(i, p, nil)})) {
				return
			}
			x.wait(chunkTime(total))
		}
		if !x.sendEvent("", head([]any{choice(i, "", o.finish)})) {
			return
		}
	}
	if req.StreamOptions != nil && req.StreamOptions.IncludeUsage && !x.sendEvent("", append(head([]any{}), orderedField{"usage", usage})) {
		return
	}
	x.write([]byte("data: [DONE]\n\n"))
}

// --- Embeddings ---

type embeddingRequest struct {
	Model          string          `json:"model"`
	Input          json.RawMessage `json:"input"`
	EncodingFormat string          `json:"encoding_format"`
	Dimensions     *float64        `json:"dimensions"`
}

func (x *exchange) embeddings() {
	var req embeddingRequest
	if !x.decode(&req) {
		return
	}
	inputs, tokens, okInput := textInputs(req.Input)
	x.noteInputs(inputs, tokens)
	m, ok := x.model(req.Model)
	if !ok {
		return
	}
	if x.proto == protoOpenAI && m.kind != kindEmbedding {
		x.apiError(http.StatusForbidden, "You are not allowed to generate embeddings from this model", "invalid_request_error", nil, nil)
		return
	}
	if !okInput || len(inputs) == 0 || (len(inputs) == 1 && inputs[0] == "") {
		if x.proto == protoOllamaCompat {
			x.badRequest("invalid input", nil, nil)
			return
		}
		x.badRequest("'$.input' is invalid. Please check the API reference.", nil, nil)
		return
	}
	if len(inputs) > maxEmbeddings {
		x.badRequest(fmt.Sprintf("Invalid 'input': array too long. Expected an array with maximum length %d, but got an array with length %d instead.", maxEmbeddings, len(inputs)), "input", "array_above_max_length")
		return
	}
	dims := m.dims
	if req.Dimensions != nil {
		if x.proto == protoOpenAI && !strings.HasPrefix(req.Model, "text-embedding-3") {
			x.badRequest("This model does not support specifying dimensions.", nil, nil)
			return
		}
		if *req.Dimensions < 1 || *req.Dimensions > float64(m.dims) {
			x.badRequest(fmt.Sprintf("Invalid value for 'dimensions' = %s. Must be less than or equal to %d.", formatNumber(*req.Dimensions), m.dims), "dimensions", nil)
			return
		}
		dims = int(*req.Dimensions)
	}
	if len(inputs)*m.dims > maxEmbeddingValues {
		x.apiError(http.StatusTooManyRequests, fmt.Sprintf("Request too large for %s on tokens per min (TPM): Limit %d. The input must be reduced in order to run successfully.", m.name, limitTokens), "tokens", nil, "rate_limit_exceeded")
		return
	}
	x.record(http.StatusOK)
	data := make([]any, 0, len(inputs))
	for i, in := range inputs {
		if x.req.Context().Err() != nil {
			return
		}
		v := shorten(embedding(x.s.seed, req.Model, in, m.dims), dims)
		var value any = v
		if req.EncodingFormat == "base64" {
			value = base64Floats(v)
		}
		data = append(data, orderedObject{{"object", "embedding"}, {"index", i}, {"embedding", value}})
	}
	x.wait(min(thinkTime(tokens, 0), 600*time.Millisecond) - time.Since(x.start))
	x.respondJSON(http.StatusOK, orderedObject{{"object", "list"}, {"data", data}, {"model", m.name}, {"usage", orderedObject{{"prompt_tokens", tokens}, {"total_tokens", tokens}}}})
}

// noteInputs stores the shape of an embedding request.
func (x *exchange) noteInputs(inputs []string, tokens int) {
	turns := make([]turn, 0, len(inputs))
	for _, in := range inputs {
		turns = append(turns, turn{Role: "user", Text: in})
	}
	x.notePrompt(turns)
	x.meta.Messages, x.meta.Roles, x.meta.RoleChars = 0, nil, nil
	x.meta.Inputs, x.meta.PromptTokens = len(inputs), tokens
}

// shorten cuts a vector to dims values and scales it back to length one.
func shorten(v []float32, dims int) []float32 {
	if dims >= len(v) {
		return v
	}
	v = v[:dims]
	norm := 0.0
	for _, f := range v {
		norm += float64(f) * float64(f)
	}
	if norm = math.Sqrt(norm); norm > 0 {
		for i := range v {
			v[i] = float32(float64(v[i]) / norm)
		}
	}
	return v
}

func base64Floats(v []float32) string {
	raw := make([]byte, 4*len(v))
	for i, f := range v {
		binary.LittleEndian.PutUint32(raw[4*i:], math.Float32bits(f))
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// --- Responses ---

type responsesRequest struct {
	Model              string          `json:"model"`
	Input              json.RawMessage `json:"input"`
	Instructions       *string         `json:"instructions"`
	Stream             bool            `json:"stream"`
	MaxOutputTokens    *float64        `json:"max_output_tokens"`
	Tools              json.RawMessage `json:"tools"`
	ToolChoice         json.RawMessage `json:"tool_choice"`
	ParallelToolCalls  *bool           `json:"parallel_tool_calls"`
	PreviousResponseID *string         `json:"previous_response_id"`
	Store              *bool           `json:"store"`
	Temperature        *float64        `json:"temperature"`
	TopP               *float64        `json:"top_p"`
	Metadata           json.RawMessage `json:"metadata"`
	Text               *struct {
		Format *responseFormat `json:"format"`
	} `json:"text"`
}

func (x *exchange) responses() {
	var req responsesRequest
	if !x.decode(&req) {
		return
	}
	x.meta.Stream = req.Stream
	turns, promptTokens := x.responseTurns(req)
	x.notePrompt(turns)
	names, toolTokens := toolNames(req.Tools)
	x.noteTools(names)
	promptTokens += toolTokens
	x.meta.PromptTokens = promptTokens
	m, ok := x.model(req.Model)
	if !ok {
		return
	}
	if x.proto == protoOpenAI && m.kind != kindChat {
		x.badRequest("The requested model cannot be used with the Responses API.", "model", nil)
		return
	}
	if len(turns) == 0 {
		x.badRequest("Missing required parameter: 'input'.", "input", "missing_required_parameter")
		return
	}
	if req.PreviousResponseID != nil && *req.PreviousResponseID != "" && !strings.HasPrefix(*req.PreviousResponseID, "resp_") {
		x.badRequest(fmt.Sprintf("Previous response with id '%s' not found.", SafeText(*req.PreviousResponseID, 80, false)), "previous_response_id", "previous_response_not_found")
		return
	}
	limit, okLimit := x.maxTokens(req.MaxOutputTokens, "max_output_tokens")
	if !okLimit {
		return
	}
	if promptTokens > m.context {
		x.contextExceeded(m.context, promptTokens, "input")
		return
	}
	q := query{Model: req.Model, Turns: turns, Tools: len(names) > 0}
	if req.Text != nil {
		req.Text.Format.apply(&q)
	}
	o := complete(x.answer(q), limit, nil)
	x.meta.CompletionTokens = len(o.pieces)
	x.record(http.StatusOK)

	r := responseObject{x: x, req: &req, model: m.name, id: "resp_" + randomHex(50), item: "msg_" + randomHex(50), created: x.s.now().Unix(), prompt: promptTokens, out: o}
	if !req.Stream {
		x.wait(thinkTime(promptTokens, len(o.pieces)) - time.Since(x.start))
		x.respondJSON(http.StatusOK, r.object(true))
		return
	}
	x.wait(min(thinkTime(promptTokens, 0), 900*time.Millisecond) - time.Since(x.start))
	x.streamHead()
	seq := 0
	send := func(name string, fields ...orderedField) bool {
		event := append(orderedObject{{"type", name}, {"sequence_number", seq}}, fields...)
		seq++
		return x.sendEvent(name, event)
	}
	part := func(text string) orderedObject {
		return orderedObject{{"type", "output_text"}, {"annotations", []any{}}, {"logprobs", []any{}}, {"text", text}}
	}
	at := []orderedField{{"item_id", r.item}, {"output_index", 0}, {"content_index", 0}}
	with := func(f ...orderedField) []orderedField { return append(append([]orderedField{}, at...), f...) }
	if !send("response.created", orderedField{"response", r.object(false)}) ||
		!send("response.in_progress", orderedField{"response", r.object(false)}) ||
		!send("response.output_item.added", orderedField{"output_index", 0}, orderedField{"item", r.message("in_progress", []any{})}) ||
		!send("response.content_part.added", with(orderedField{"part", part("")})...) {
		return
	}
	for _, p := range o.pieces {
		if !send("response.output_text.delta", with(orderedField{"delta", p}, orderedField{"logprobs", []any{}})...) {
			return
		}
		x.wait(chunkTime(len(o.pieces)))
	}
	status, final := "completed", "response.completed"
	if o.finish == "length" {
		status, final = "incomplete", "response.incomplete"
	}
	_ = send("response.output_text.done", with(orderedField{"text", o.text}, orderedField{"logprobs", []any{}})...) &&
		send("response.content_part.done", with(orderedField{"part", part(o.text)})...) &&
		send("response.output_item.done", orderedField{"output_index", 0}, orderedField{"item", r.message(status, []any{part(o.text)})}) &&
		send(final, orderedField{"response", r.object(true)})
}

// responseTurns reads the input of the responses API: a string or a list of items.
func (x *exchange) responseTurns(req responsesRequest) (turns []turn, tokens int) {
	tokens = 3
	add := func(role, text string, images int) {
		x.meta.Images += images
		turns = append(turns, turn{Role: role, Text: text})
		tokens += 4 + countTokens(text) + images*imageTokens
	}
	var text string
	var items []struct {
		Type      string          `json:"type"`
		Role      string          `json:"role"`
		Content   json.RawMessage `json:"content"`
		Name      string          `json:"name"`
		Arguments string          `json:"arguments"`
		Output    json.RawMessage `json:"output"`
	}
	switch {
	case json.Unmarshal(req.Input, &text) == nil && text != "":
		if req.Instructions != nil {
			add("system", *req.Instructions, 0)
		}
		add("user", text, 0)
	case json.Unmarshal(req.Input, &items) == nil && len(items) > 0:
		if req.Instructions != nil {
			add("system", *req.Instructions, 0)
		}
		for _, it := range items {
			switch {
			case strings.HasSuffix(it.Type, "_output"):
				out, images := contentText(it.Output)
				add("tool", out, images)
			case strings.HasSuffix(it.Type, "_call"):
				add("assistant", it.Name+" "+it.Arguments, 0)
			default:
				t, images := contentText(it.Content)
				add(it.Role, t, images)
			}
		}
	}
	return turns, tokens
}

type responseObject struct {
	x       *exchange
	req     *responsesRequest
	model   string
	id      string
	item    string
	created int64
	prompt  int
	out     completion
}

func (r responseObject) message(status string, content []any) orderedObject {
	return orderedObject{{"id", r.item}, {"type", "message"}, {"status", status}, {"content", content}, {"role", "assistant"}}
}

// maxEchoedField bounds a request field that the real server repeats in its answer.
const maxEchoedField = 32 << 10

func echoed(raw json.RawMessage, fallback any) any {
	if len(raw) == 0 || len(raw) > maxEchoedField || !utf8.Valid(raw) || string(raw) == "null" {
		return fallback
	}
	return raw
}

func (r responseObject) object(done bool) orderedObject {
	status, output := "in_progress", []any{}
	var usage, incomplete, limit, instructions, previous any
	if done {
		status = "completed"
		if r.out.finish == "length" {
			status, incomplete = "incomplete", orderedObject{{"reason", "max_output_tokens"}}
		}
		output = append(output, r.message(status, []any{orderedObject{{"type", "output_text"}, {"annotations", []any{}}, {"logprobs", []any{}}, {"text", r.out.text}}}))
		usage = orderedObject{{"input_tokens", r.prompt}, {"input_tokens_details", orderedObject{{"cached_tokens", 0}}},
			{"output_tokens", len(r.out.pieces)}, {"output_tokens_details", orderedObject{{"reasoning_tokens", 0}}},
			{"total_tokens", r.prompt + len(r.out.pieces)}}
	}
	if r.req.MaxOutputTokens != nil {
		limit = int(min(*r.req.MaxOutputTokens, 1<<30))
	}
	if r.req.Instructions != nil && len(*r.req.Instructions) <= maxEchoedField {
		instructions = *r.req.Instructions
	}
	if r.req.PreviousResponseID != nil {
		previous = SafeText(*r.req.PreviousResponseID, 80, false)
	}
	number := func(v *float64, fallback float64) float64 {
		if v != nil {
			return *v
		}
		return fallback
	}
	flag := func(v *bool) bool { return v == nil || *v }
	return orderedObject{
		{"id", r.id}, {"object", "response"}, {"created_at", r.created}, {"status", status}, {"background", false},
		{"error", nil}, {"incomplete_details", incomplete}, {"instructions", instructions}, {"max_output_tokens", limit},
		{"max_tool_calls", nil}, {"model", r.model}, {"output", output}, {"parallel_tool_calls", flag(r.req.ParallelToolCalls)},
		{"previous_response_id", previous}, {"prompt_cache_key", nil}, {"reasoning", orderedObject{{"effort", nil}, {"summary", nil}}},
		{"safety_identifier", nil}, {"service_tier", "default"}, {"store", flag(r.req.Store)}, {"temperature", number(r.req.Temperature, 1)},
		{"text", orderedObject{{"format", orderedObject{{"type", "text"}}}, {"verbosity", "medium"}}},
		{"tool_choice", echoed(r.req.ToolChoice, "auto")}, {"tools", echoed(r.req.Tools, []any{})}, {"top_logprobs", 0},
		{"top_p", number(r.req.TopP, 1)}, {"truncation", "disabled"}, {"usage", usage}, {"user", nil},
		{"metadata", echoed(r.req.Metadata, orderedObject{})},
	}
}
