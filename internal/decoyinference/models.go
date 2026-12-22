package decoyinference

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
	"strings"
	"time"
)

type modelKind int

const (
	kindChat modelKind = iota
	kindCompletion
	kindEmbedding
)

// openAIModel is one entry of /v1/models.
type openAIModel struct {
	ID      string
	Created int64
	Kind    modelKind
	Context int // context window in tokens
	Dims    int // embedding length

	Snapshot string // dated name written into answers, "" for the same name
}

// defaultOpenAIModels is the built-in list. IDs are the protocol's public model names; gpt-4o is also
// named by the gateway_config decoy route.
var defaultOpenAIModels = []openAIModel{
	{"gpt-4o", 1715367049, kindChat, 128000, 0, "gpt-4o-2024-08-06"},
	{"gpt-4o-mini", 1721172741, kindChat, 128000, 0, "gpt-4o-mini-2024-07-18"},
	{"gpt-4.1", 1744316542, kindChat, 1047576, 0, "gpt-4.1-2025-04-14"},
	{"gpt-4.1-mini", 1744318173, kindChat, 1047576, 0, "gpt-4.1-mini-2025-04-14"},
	{"gpt-5.4", 1772500000, kindChat, 400000, 0, ""},
	{"gpt-5.4-mini", 1772500100, kindChat, 400000, 0, ""},
	{"gpt-5.5", 1776800000, kindChat, 400000, 0, ""},
	{"gpt-3.5-turbo-instruct", 1692901427, kindCompletion, 4097, 0, ""},
	{"text-embedding-3-small", 1705948997, kindEmbedding, 8192, 1536, ""},
	{"text-embedding-3-large", 1705953180, kindEmbedding, 8192, 3072, ""},
	{"text-embedding-ada-002", 1671217299, kindEmbedding, 8192, 1536, ""},
}

func openAICatalog(names []string) []openAIModel {
	if len(names) == 0 {
		return defaultOpenAIModels
	}
	known := make(map[string]openAIModel, len(defaultOpenAIModels))
	for _, m := range defaultOpenAIModels {
		known[m.ID] = m
	}
	out := make([]openAIModel, 0, len(names))
	for i, name := range names {
		if m, ok := known[name]; ok {
			out = append(out, m)
			continue
		}
		m := openAIModel{ID: name, Created: 1735689600 + int64(i)*86400, Kind: kindChat, Context: 128000}
		switch lower := strings.ToLower(name); {
		case strings.Contains(lower, "embed"):
			m.Kind, m.Context, m.Dims = kindEmbedding, 8192, 1536
		case strings.Contains(lower, "instruct") && strings.HasPrefix(lower, "gpt-3.5"):
			m.Kind = kindCompletion
		}
		out = append(out, m)
	}
	return out
}

// ollamaModel is one entry of /api/tags.
type ollamaModel struct {
	Name         string
	Digest       string
	Size         int64
	Family       string
	Parameters   string
	ParamCount   int64
	Quantization string
	FileType     int
	Context      int
	Dims         int
	Layers       int
	Heads        int
	HeadsKV      int
	FeedForward  int
	Vocab        int
	Modified     time.Time
}

// defaultOllamaModels is the built-in list, with digests, sizes, and details from the public API
// documentation.
var defaultOllamaModels = []ollamaModel{
	{Name: "llama3.2:latest", Digest: "a80c4f17acd55265feec403c7aef86be0c25983ab279d83f3bcd3abbcb5b8b72", Size: 2019393189,
		Family: "llama", Parameters: "3.2B", ParamCount: 3212749888, Quantization: "Q4_K_M", FileType: 15,
		Context: 131072, Dims: 3072, Layers: 28, Heads: 24, HeadsKV: 8, FeedForward: 8192, Vocab: 128256},
	{Name: "mistral:latest", Digest: "2ae6f6dd7a3dd734790bbbf58b8909a606e0e7e97e94b7604e0aa7ae4490e6d8", Size: 4113301824,
		Family: "llama", Parameters: "7.2B", ParamCount: 7248023552, Quantization: "Q4_0", FileType: 2,
		Context: 32768, Dims: 4096, Layers: 32, Heads: 32, HeadsKV: 8, FeedForward: 14336, Vocab: 32768},
}

// ollamaCatalog returns the configured models. Details of names that are not built in are derived from the
// name and seed. installed is the first start of the service; the models look pulled 5 to 85 days before.
func ollamaCatalog(names []string, seed []byte, installed time.Time) []ollamaModel {
	known := make(map[string]ollamaModel, len(defaultOllamaModels))
	for _, m := range defaultOllamaModels {
		known[m.Name] = m
	}
	list := defaultOllamaModels
	if len(names) > 0 {
		list = make([]ollamaModel, 0, len(names))
		for _, name := range names {
			full := ollamaTag(name)
			m, ok := known[full]
			if !ok {
				m = known["llama3.2:latest"]
				m.Name = full
				m.Digest = hex.EncodeToString(derive(seed, "ollama-digest", full))
				if strings.Contains(strings.ToLower(full), "embed") {
					m.Family, m.Parameters, m.ParamCount, m.Quantization, m.FileType = "nomic-bert", "137M", 136727040, "F16", 1
					m.Size, m.Context, m.Dims, m.Layers, m.Heads, m.HeadsKV, m.FeedForward, m.Vocab = 274302450, 2048, 768, 12, 12, 12, 3072, 30522
				} else {
					m.Size += int64(binary.BigEndian.Uint32(derive(seed, "ollama-size", full)) % 90000000)
				}
			}
			list = append(list, m)
		}
	}
	out := make([]ollamaModel, len(list))
	copy(out, list)
	for i := range out {
		offset := binary.BigEndian.Uint64(derive(seed, "ollama-modified", out[i].Name)) % uint64(80*24*time.Hour)
		out[i].Modified = installed.UTC().Add(-5 * 24 * time.Hour).Add(-time.Duration(offset))
	}
	return out
}

// ollamaTag adds the default tag to a model name.
func ollamaTag(name string) string {
	last := name[strings.LastIndexByte(name, '/')+1:]
	if name != "" && !strings.Contains(last, ":") {
		return name + ":latest"
	}
	return name
}

func derive(seed []byte, parts ...string) []byte {
	mac := hmac.New(sha256.New, seed)
	for _, p := range parts {
		mac.Write([]byte(p))
		mac.Write([]byte{0})
	}
	return mac.Sum(nil)
}

// maxEmbeddedPieces bounds the text pieces that shape one vector.
const maxEmbeddedPieces = 48

// embedding returns a unit vector for text. Equal texts give equal vectors, texts that share words are
// closer than texts that do not, and every pair has a small positive similarity, as with real models.
func embedding(seed []byte, model, text string, dims int) []float32 {
	sum := make([]float64, dims)
	add := func(label string, weight float64) {
		state := binary.BigEndian.Uint64(derive(seed, "embedding", model, label))
		for i := range sum {
			// splitmix64
			state += 0x9e3779b97f4a7c15
			z := state
			z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
			z = (z ^ (z >> 27)) * 0x94d049bb133111eb
			z ^= z >> 31
			sum[i] += weight * (float64(z>>11)/(1<<53)*2 - 1)
		}
	}
	add("\x00base", 1.2)
	add("\x00text"+text, 0.8)
	pieces := splitTokens(strings.ToLower(clip(text, 4096)))
	if len(pieces) > maxEmbeddedPieces {
		pieces = pieces[:maxEmbeddedPieces]
	}
	weight := 2 / math.Sqrt(float64(max(len(pieces), 1)))
	for _, p := range pieces {
		if p = strings.TrimSpace(p); p != "" {
			add(p, weight)
		}
	}
	norm := 0.0
	for _, v := range sum {
		norm += v * v
	}
	norm = math.Sqrt(norm)
	out := make([]float32, dims)
	for i, v := range sum {
		out[i] = float32(v / norm)
	}
	return out
}
