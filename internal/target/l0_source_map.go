package target

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	maxMapSources     = 20000
	maxMapSections    = 5000
	maxMapNesting     = 2
	maxSourceSamples  = 5
	unknownSourceSize = -1
)

// sourceMapRecord describes one published source map. It never holds source code.
type sourceMapRecord struct {
	bundle, path   string
	discovery      string // comment, header, bundle_suffix, inline
	bundler        string
	sources        int // unknownSourceSize when the map was cut before its source list
	withContent    int
	firstParty     int
	privateModules int
	absolutePaths  bool
	truncated      bool
	samples        []string
	keys           []bundleKey
}

func (r sourceMapRecord) data() map[string]any {
	samples := r.samples
	if samples == nil {
		samples = []string{}
	}
	return map[string]any{
		"bundle_path":              r.bundle,
		"map_path":                 r.path,
		"discovery":                r.discovery,
		"source_count":             r.sources,
		"sources_content":          r.withContent > 0,
		"first_party_source_count": r.firstParty,
		"private_module_count":     r.privateModules,
		"absolute_build_paths":     r.absolutePaths,
		"truncated":                r.truncated,
		"source_path_examples":     samples,
	}
}

var (
	privateModuleRe  = regexp.MustCompile(`(?i)(?:^|[/._-])(?:admin|internal|private|backoffice|back-office|staff|superadmin|superuser|impersonat(?:e|ion)|ops|debug)(?:[/._-]|$)`)
	absoluteSourceRe = regexp.MustCompile(`(?i)^(?:file://)?/?(?:/(?:Users|home|root|var|srv|opt|builds?|workspace|app)/|[A-Z]:[/\\])`)
	homeDirectoryRe  = regexp.MustCompile(`(?i)([/\\](?:Users|home)[/\\])[^/\\]+`)
)

// mapAccumulator collects source map facts across nested sections.
type mapAccumulator struct {
	rec      sourceMapRecord
	complete bool // a source list was read
	mappings bool
}

// parseSourceMap confirms that data is a version 3 source map with a source list and summarizes it.
// HTML, arbitrary JSON, and other version-carrying documents are rejected. A map cut at the read limit
// before its source list is still confirmed by its version and mappings, with the source count unknown.
func parseSourceMap(data []byte, truncated bool) (sourceMapRecord, bool) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if bytes.HasPrefix(data, []byte(")]}'")) { // anti-XSSI prefix allowed by the source map specification
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			data = data[i+1:]
		}
	}
	if trimmed := bytes.TrimLeft(data, " \t\r\n"); len(trimmed) == 0 || trimmed[0] != '{' {
		return sourceMapRecord{}, false
	}
	acc := &mapAccumulator{}
	dec := json.NewDecoder(bytes.NewReader(data))
	version, err := acc.object(dec, 0)
	if version != 3 || (err != nil && !truncated) {
		return sourceMapRecord{}, false
	}
	if !acc.complete {
		if !truncated || (!acc.mappings && acc.rec.sources == 0) {
			return sourceMapRecord{}, false
		}
		if acc.rec.sources == 0 {
			acc.rec.sources = unknownSourceSize
		}
	}
	acc.rec.truncated = truncated
	return acc.rec, true
}

// object reads one source map object and returns its version.
func (a *mapAccumulator) object(dec *json.Decoder, depth int) (version int, err error) {
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return 0, errNotSourceMap(err)
	}
	var names []string
	var hits []bundleKey
	defer func() {
		for _, hit := range hits {
			if idx := hit.sourceIndex; idx < len(names) {
				// Published packages carry sample keys in their comments. A key that reaches the
				// browser from a dependency is found in the bundle itself.
				if !isFirstPartySource(strings.ToLower(names[idx])) {
					continue
				}
				hit.source = displaySourcePath(names[idx])
			}
			a.rec.keys = append(a.rec.keys, hit)
		}
	}()
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return version, err
		}
		key, _ := tok.(string)
		switch key {
		case "version":
			var v any
			if err := dec.Decode(&v); err != nil {
				return version, err
			}
			if n, ok := v.(float64); ok {
				version = int(n)
			}
		case "sources":
			err = eachString(dec, maxMapSources, func(_ int, s string) {
				names = append(names, s)
				a.source(s)
			})
			if err != nil {
				return version, err
			}
			a.complete = true
		case "sourcesContent":
			err = eachString(dec, maxMapSources, func(i int, s string) {
				if strings.TrimSpace(s) == "" {
					return
				}
				a.rec.withContent++
				for _, k := range scanBundleKeys(s) {
					k.sourceIndex = i
					hits = append(hits, k)
				}
			})
			if err != nil {
				return version, err
			}
		case "sections":
			if depth >= maxMapNesting {
				return version, errNotSourceMap(nil)
			}
			if err := a.sections(dec, depth); err != nil {
				return version, err
			}
		case "mappings":
			a.mappings = true
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return version, err
			}
			if len(skip) == 0 || skip[0] != '"' {
				return version, errNotSourceMap(nil)
			}
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return version, err
			}
		}
	}
	_, err = dec.Token()
	return version, err
}

// sections reads an index map: an array of {"offset": ..., "map": {...}}.
func (a *mapAccumulator) sections(dec *json.Decoder, depth int) error {
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return errNotSourceMap(err)
	}
	for n := 0; dec.More(); n++ {
		if n >= maxMapSections {
			return errNotSourceMap(nil)
		}
		if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
			return errNotSourceMap(err)
		}
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return err
			}
			if key, _ := tok.(string); key == "map" {
				if _, err := a.object(dec, depth+1); err != nil {
					return err
				}
				continue
			}
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

// eachString reads an array of strings or nulls. Entries past limit are read and ignored.
func eachString(dec *json.Decoder, limit int, fn func(int, string)) error {
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return errNotSourceMap(err)
	}
	for i := 0; dec.More(); i++ {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch v := tok.(type) {
		case string:
			if i < limit {
				fn(i, v)
			}
		case nil:
			if i < limit {
				fn(i, "")
			}
		default:
			return errNotSourceMap(nil)
		}
	}
	_, err := dec.Token()
	return err
}

type sourceMapError string

func (e sourceMapError) Error() string { return string(e) }

func errNotSourceMap(err error) error {
	if err != nil {
		return err
	}
	return sourceMapError("target: not a source map")
}

// source classifies one entry of the source list.
func (a *mapAccumulator) source(raw string) {
	a.rec.sources++
	lower := strings.ToLower(raw)
	if a.rec.bundler == "" {
		switch {
		case strings.HasPrefix(lower, "webpack://_n_e/"), strings.HasPrefix(lower, "turbopack://"):
			a.rec.bundler = "next"
		case strings.HasPrefix(lower, "webpack:"):
			a.rec.bundler = "webpack"
		}
	}
	if !isFirstPartySource(lower) {
		return
	}
	a.rec.firstParty++
	private := privateModuleRe.MatchString(raw)
	if private {
		a.rec.privateModules++
	}
	if absoluteSourceRe.MatchString(raw) {
		a.rec.absolutePaths = true
	}
	// Examples prefer modules whose name says they are private.
	sample := displaySourcePath(raw)
	if len(a.rec.samples) < maxSourceSamples {
		a.rec.samples = appendUniqueStr(a.rec.samples, sample)
	} else if private && a.rec.privateModules <= maxSourceSamples {
		a.rec.samples[a.rec.privateModules-1] = sample
	}
}

// isFirstPartySource reports whether a source path is project code rather than a dependency or generated glue.
func isFirstPartySource(lower string) bool {
	if strings.TrimSpace(lower) == "" || strings.ContainsRune(lower, 0) {
		return false
	}
	for _, marker := range []string{
		"node_modules/", "/~/", "webpack/bootstrap", "webpack/runtime", "webpack/universalmodule", "(webpack)",
		"/webpack/", "vite/modulepreload-polyfill", "vite/preload-helper", "commonjshelpers", "[turbopack]",
		"external ", "/.pnpm/", "/.yarn/", "ignored|",
	} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	return true
}

// displaySourcePath sanitizes a source path and masks the user name of a home directory.
func displaySourcePath(raw string) string {
	return core.SanitizeUntrustedText(homeDirectoryRe.ReplaceAllString(raw, "${1}*"), 160)
}

// parseInlineSourceMaps decodes data: URI maps and merges them into one record.
func parseInlineSourceMaps(refs []string) (sourceMapRecord, bool) {
	var merged sourceMapRecord
	found := false
	for _, ref := range refs {
		meta, payload, ok := strings.Cut(ref, ",")
		if !ok {
			continue
		}
		var raw []byte
		if strings.HasSuffix(strings.ToLower(strings.TrimSpace(meta)), ";base64") {
			decoded, err := base64.StdEncoding.DecodeString(payload)
			if err != nil {
				if decoded, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(payload, "=")); err != nil {
					continue
				}
			}
			raw = decoded
		} else {
			unescaped, err := url.PathUnescape(payload)
			if err != nil {
				continue
			}
			raw = []byte(unescaped)
		}
		rec, ok := parseSourceMap(raw, false)
		if !ok {
			continue
		}
		found = true
		merged.sources += rec.sources
		merged.withContent += rec.withContent
		merged.firstParty += rec.firstParty
		merged.privateModules += rec.privateModules
		merged.absolutePaths = merged.absolutePaths || rec.absolutePaths
		merged.keys = append(merged.keys, rec.keys...)
		if merged.bundler == "" {
			merged.bundler = rec.bundler
		}
		for _, s := range rec.samples {
			if len(merged.samples) < maxSourceSamples {
				merged.samples = appendUniqueStr(merged.samples, s)
			}
		}
	}
	return merged, found
}
