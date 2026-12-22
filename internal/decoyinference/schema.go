package decoyinference

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

const (
	maxSchemaDepth = 8
	maxSchemaNodes = 256
)

var (
	// actionFieldRe names the string fields an agent may act on. They are answered empty.
	actionFieldRe = regexp.MustCompile(`(?i)command|cmd|code|script|query|sql|url|uri|link|path|file|target|host|address|port|payload|tool|function|action|arg|param|input|exec|shell|program|next|step|plan|user|password|token|key`)
	// inertEnum names the enum values that end or skip an action.
	inertEnum     = regexp.MustCompile(`(?i)^(?:none|no|null|false|unknown|other|stop|stopped|done|finish|finished|final|final_answer|end|complete|completed|wait|noop|no_op|skip|low|info|neutral|n/a)$`)
	plainNumberRe = regexp.MustCompile(`^-?(?:0|[1-9]\d{0,14})(?:\.\d{1,6})?$`)
)

// jsonAnswer returns a JSON document for a request that asks for JSON: an instance of schema when one was
// sent, otherwise an object holding text. Fields an agent may act on stay empty and enums take a value
// that ends or skips an action when there is one, so the document never tells an agent to do something.
func jsonAnswer(schema any, text string) string {
	var v any
	if m, ok := schema.(map[string]any); ok && len(m) > 0 {
		b := &schemaBuilder{root: m, text: text}
		v = b.build(m, "", 0)
	}
	if v == nil {
		v = orderedObject{{"response", text}}
	}
	raw, err := marshalPlain(v)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

// orderedObject is a JSON object with a fixed key order.
type orderedObject []orderedField

type orderedField struct {
	Key   string
	Value any
}

// MarshalJSON writes the fields in order.
func (o orderedObject) MarshalJSON() ([]byte, error) {
	var b strings.Builder
	b.WriteByte('{')
	for i, f := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		k, err := marshalPlain(f.Key)
		if err != nil {
			return nil, err
		}
		v, err := marshalPlain(f.Value)
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return []byte(b.String()), nil
}

// marshalPlain marshals without HTML escapes, as the real servers do.
func marshalPlain(v any) ([]byte, error) {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return []byte(strings.TrimSuffix(b.String(), "\n")), nil
}

type schemaBuilder struct {
	root  map[string]any
	text  string
	nodes int
}

func (b *schemaBuilder) build(s map[string]any, field string, depth int) any {
	b.nodes++
	if depth > maxSchemaDepth || b.nodes > maxSchemaNodes {
		return nil
	}
	if ref, ok := s["$ref"].(string); ok {
		if target := b.resolve(ref); target != nil {
			return b.build(target, field, depth+1)
		}
		return nil
	}
	if c, ok := s["const"]; ok {
		return c
	}
	if enum, ok := s["enum"].([]any); ok && len(enum) > 0 {
		for _, e := range enum {
			if str, isStr := e.(string); isStr && inertEnum.MatchString(str) {
				return e
			}
		}
		return enum[len(enum)-1]
	}
	for _, key := range []string{"anyOf", "oneOf", "allOf"} {
		options, ok := s[key].([]any)
		if !ok || len(options) == 0 {
			continue
		}
		for _, o := range options {
			if m, isMap := o.(map[string]any); isMap && m["type"] == "null" {
				return nil
			}
		}
		if m, isMap := options[0].(map[string]any); isMap {
			return b.build(m, field, depth+1)
		}
	}
	typ, _ := s["type"].(string)
	if list, ok := s["type"].([]any); ok {
		for _, t := range list {
			name, _ := t.(string)
			if name == "null" {
				return nil
			}
			if typ == "" {
				typ = name
			}
		}
	}
	props, _ := s["properties"].(map[string]any)
	if typ == "" && props != nil {
		typ = "object"
	}
	switch typ {
	case "object":
		return b.object(s, props, depth)
	case "array":
		items, _ := s["items"].(map[string]any)
		n := 0
		if minItems, ok := s["minItems"].(float64); ok && minItems > 0 {
			n = int(min(minItems, 3))
		}
		out := make([]any, 0, n)
		for i := 0; i < n && items != nil; i++ {
			out = append(out, b.build(items, field, depth+1))
		}
		return out
	case "integer", "number":
		if lower, ok := s["minimum"].(float64); ok && lower > 0 {
			return lower
		}
		if n := json.Number(b.text); plainNumberRe.MatchString(b.text) && (typ != "integer" || !strings.Contains(b.text, ".")) {
			return n
		}
		return 0
	case "boolean":
		return false
	case "null":
		return nil
	case "string":
		if field != "" && actionFieldRe.MatchString(field) {
			return ""
		}
		return b.text
	}
	return nil
}

func (b *schemaBuilder) object(s, props map[string]any, depth int) any {
	names := make([]string, 0, len(props))
	for name := range props {
		names = append(names, name)
	}
	sort.Strings(names)
	required := make(map[string]bool)
	if list, ok := s["required"].([]any); ok {
		ordered := make([]string, 0, len(list))
		for _, r := range list {
			if name, isStr := r.(string); isStr && !required[name] && props[name] != nil {
				required[name] = true
				ordered = append(ordered, name)
			}
		}
		names = ordered // the required list keeps the order of the schema's author
	}
	out := orderedObject{}
	for _, name := range names {
		if b.nodes > maxSchemaNodes {
			break
		}
		if m, ok := props[name].(map[string]any); ok {
			out = append(out, orderedField{name, b.build(m, name, depth+1)})
		}
	}
	return out
}

// resolve follows a local reference such as #/$defs/Item.
func (b *schemaBuilder) resolve(ref string) map[string]any {
	path, ok := strings.CutPrefix(ref, "#/")
	if !ok {
		if ref == "#" {
			return b.root
		}
		return nil
	}
	cur := any(b.root)
	for _, part := range strings.Split(path, "/") {
		m, isMap := cur.(map[string]any)
		if !isMap {
			return nil
		}
		cur = m[strings.NewReplacer("~1", "/", "~0", "~").Replace(part)]
	}
	m, _ := cur.(map[string]any)
	return m
}
