package llm

import (
	"bytes"
	"cmp"
	"context"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Level says how much thought a request deserves.
type Level string

const (
	LevelRoute  Level = "route"  // to sort a message. KYUU sets it, and a small model does it
	LevelQuick  Level = "quick"  // to say what is plain to see
	LevelNormal Level = "normal" // to look into something
	LevelJudge  Level = "judge"  // to say whether something is safe. KYUU sets it
	LevelDeep   Level = "deep"   // to follow a trail with several possible explanations
)

// ParseLevel reads a level that a model wrote.
func ParseLevel(s string) Level {
	switch l := Level(strings.ToLower(strings.TrimSpace(s))); l {
	case LevelQuick, LevelDeep:
		return l
	default:
		return LevelNormal
	}
}

// Choice is the model for a request and how long it thinks. An empty field leaves that to the client.
type Choice struct{ Model, Effort string }

// Model is one that a provider offers for the sign-in or the key of the person.
type Model struct {
	ID      string
	Name    string
	Efforts []string
}

// families hold what the providers call their small and their strong models. The person chooses the model that looks and
// judges, and the strong one does it until then.
var families = map[string]struct{ small, strong string }{
	ProviderClaudeCode: {"haiku", "opus"},
	ProviderAnthropic:  {"haiku", "opus"},
	ProviderOpenAI:     {"luna", "astra"},
	ProviderDeepSeek:   {"", "pro"}, // deepseek-flash is the newest small one, and the default
	ProviderCodex:      {"luna", ""},
}

// modelName splits the name of a model into its line and its version, as in gpt-6-luna and claude-opus-5-6.
var modelName = regexp.MustCompile(`^(?:gpt-[0-9.]+-|claude-|deepseek-(?:v[0-9.]+-)?)([a-z]+)(?:-[0-9-]+)?$`)

func lineOf(id string) string {
	if m := modelName.FindStringSubmatch(id); m != nil {
		return m[1]
	}
	return ""
}

// Follow finds a model in a list. One that is gone gives way to the newest of its line, and has none without one.
func Follow(models []Model, id string) string {
	if slices.ContainsFunc(models, func(m Model) bool { return m.ID == id }) {
		return id
	}
	return newest(models, lineOf(id))
}

func newest(models []Model, line string) string {
	i := slices.IndexFunc(models, func(m Model) bool { return cmp.Or(lineOf(m.ID), m.ID) == line })
	if line == "" || i < 0 {
		return ""
	}
	return models[i].ID
}

// latest leaves out the models that have a newer one of their line before them.
func latest(models []Model) []Model {
	seen := make(map[string]bool)
	return slices.DeleteFunc(slices.Clone(models), func(m Model) bool {
		line := lineOf(m.ID)
		old := line != "" && seen[line]
		seen[line] = true
		return old
	})
}

var usualEfforts = []string{"low", "medium", "high", "xhigh", "max"}

// Claude Code takes the family names and picks the latest model of each.
var claudeModels = []Model{
	{ID: "haiku", Name: "Haiku", Efforts: usualEfforts},
	{ID: "sonnet", Name: "Sonnet", Efforts: usualEfforts},
	{ID: "opus", Name: "Opus", Efforts: usualEfforts},
	{ID: "fable", Name: "Fable", Efforts: usualEfforts},
}

const (
	modelsKept = time.Hour
	modelsPace = time.Minute // between two tries
	modelsWait = 10 * time.Second
)

// lister is a client whose provider tells what models it has.
type lister interface {
	list(ctx context.Context) ([]Model, error)
	listKey() string // tells the lists of different sign-ins apart
}

type listing struct {
	models []Model
	asked  time.Time
}

var listings = struct {
	sync.Mutex
	by map[string]listing
}{by: make(map[string]listing)}

// Models lists what a client can use, with the newest of each line. It asks the provider about once an hour, so that a
// new model comes into use by itself. A client without a list has nil.
func Models(ctx context.Context, c Client) []Model {
	from, ok := c.(lister)
	if !ok {
		return nil
	}
	key := c.Provider() + "\n" + from.listKey()
	listings.Lock()
	known := listings.by[key]
	wait := modelsPace
	if len(known.models) > 0 {
		wait = modelsKept
	}
	if time.Since(known.asked) < wait {
		listings.Unlock()
		return known.models
	}
	known.asked = time.Now()
	listings.by[key] = known
	listings.Unlock()

	ctx, cancel := context.WithTimeout(ctx, modelsWait)
	defer cancel()
	models, err := from.list(ctx)
	if err != nil || len(models) == 0 {
		return known.models
	}
	known.models = latest(models)
	listings.Lock()
	listings.by[key] = known
	listings.Unlock()
	return known.models
}

func (c *cliClient) listKey() string { return c.path }

func (c *cliClient) list(ctx context.Context) ([]Model, error) {
	switch c.provider {
	case ProviderClaudeCode:
		return claudeModels, nil
	case ProviderCodex:
		return codexModels(ctx, c.path)
	case ProviderAntigravity:
		return agyModels(ctx, c.path)
	default:
		return nil, nil
	}
}

// agyModels reads the list of agy. Its models carry the effort in their name.
func agyModels(ctx context.Context, path string) ([]Model, error) {
	cmd := exec.CommandContext(ctx, path, "models")
	cmd.Env = cliEnvironment()
	cmd.WaitDelay = cliWaitDelay
	raw, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var out []Model
	for line := range bytes.Lines(raw) {
		id, name, ok := strings.Cut(strings.TrimSpace(string(line)), "\t")
		if ok && cliSessionID.MatchString(id) {
			out = append(out, Model{ID: id, Name: strings.TrimSpace(name)})
		}
	}
	return out, nil
}

// Choose picks for a level among the models of a provider. What somebody set stays.
func Choose(provider string, models []Model, set Choice, level Level) Choice {
	provider = NormalizeProvider(provider)
	line := families[provider].strong
	if level == LevelRoute {
		line = families[provider].small
	}
	effort := map[Level]string{LevelRoute: "low", LevelQuick: "low", LevelDeep: "high"}[level]
	model := newest(models, line)
	switch provider {
	case ProviderClaudeCode:
		model = line
	case ProviderCodex: // it names its best model first
		if model == "" && len(models) > 0 {
			model = models[0].ID
		}
	case ProviderAntigravity: // which of its models is the small one, the names do not say
	case ProviderAnthropic, ProviderOpenAI, ProviderDeepSeek:
		return Choice{Model: cmp.Or(set.Model, model)}
	default:
		return set
	}
	out := Choice{Model: cmp.Or(set.Model, model), Effort: cmp.Or(set.Effort, effort, "medium")}
	if i := slices.IndexFunc(models, func(m Model) bool { return m.ID == out.Model }); i >= 0 && !slices.Contains(models[i].Efforts, out.Effort) {
		out.Effort = ""
	}
	return out
}

// newestFor picks the model of an API client that nobody chose one for. Requests without a level, such as those of the
// regular audits, stay with the line of the default.
func newestFor(ctx context.Context, c Client, byDefault string, level Level) string {
	models := Models(ctx, c)
	if level == "" {
		return cmp.Or(newest(models, lineOf(byDefault)), byDefault)
	}
	return cmp.Or(Choose(c.Provider(), models, Choice{}, level).Model, byDefault)
}

// chosen gives each request the model and the effort for its level.
type chosen struct {
	Client
	choose func(Level) Choice
}

// WithChoice returns a client that asks choose for what a request does not set itself.
func WithChoice(c Client, choose func(Level) Choice) Client {
	return chosen{Client: c, choose: choose}
}

func (c chosen) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	if req.Choice == (Choice{}) {
		req.Choice = c.choose(req.Level)
	}
	return c.Client.Complete(ctx, req)
}
