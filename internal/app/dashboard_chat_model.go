package app

import (
	"context"
	"fmt"
	"slices"

	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/llm"
)

// chatPick is what somebody chose for an AI on the page.
type chatPick struct {
	Model string `json:"model,omitempty"`
}

// modelList is what the AI of an engine offers.
type modelList struct {
	provider string
	models   []llm.Model
}

// loadModels gets the models of an engine, so that a new one shows up and comes into use by itself.
func (c *dashboardChat) loadModels(ctx context.Context, engine string) {
	if engine == chatEngineRules || c.cfg.Config == nil || c.cfg.LLMClient != nil {
		return
	}
	c.mu.Lock()
	cfg, vault := c.llmConfigLocked(engine), c.vault
	c.mu.Unlock()
	client, err := llm.NewClient(cfg, vault, c.cfg.Global.HTTPClient)
	if err != nil || client == nil {
		return
	}
	next := modelList{provider: client.Provider(), models: llm.Models(ctx, client)}
	c.mu.Lock()
	same := c.models[engine].provider == next.provider && slices.EqualFunc(c.models[engine].models, next.models, func(a, b llm.Model) bool { return a.ID == b.ID })
	c.models[engine] = next
	c.mu.Unlock()
	if !same && len(next.models) > 0 && c.cfg.Publish != nil {
		c.cfg.Publish(dashboard.StreamEvent{Kind: "chat", Summary: "Models listed"})
	}
}

// choice is the model and the effort of an engine for a level. The person chooses the model that looks and judges. The
// first step only sorts the message, so a small model does it. The model of kyuu.yaml is for all of it.
func (c *dashboardChat) choice(engine string, level llm.Level) llm.Choice {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.choiceLocked(engine, level)
}

func (c *dashboardChat) choiceLocked(engine string, level llm.Level) llm.Choice {
	var set llm.Choice
	if level != llm.LevelRoute {
		set.Model = c.state.Picks[engine].Model
		if models := c.models[engine].models; len(models) > 0 {
			set.Model = llm.Follow(models, set.Model)
		}
	}
	if set.Model == "" && c.cfg.Config != nil {
		set.Model = c.llmConfigLocked(engine).Model
	}
	list := c.models[engine]
	return llm.Choose(firstNonEmpty(list.provider, engine), list.models, set, level)
}

// by names a choice for the page.
func (c *dashboardChat) by(engine string, choice llm.Choice, otherwise string) *dashboard.ChatBy {
	name := firstNonEmpty(choice.Model, otherwise)
	if name == "" || name == "default" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.models[engine].models {
		if m.ID == name {
			name = m.Name
		}
	}
	return &dashboard.ChatBy{Model: name, Effort: choice.Effort}
}

// modelsOf are the models of an engine on the page, and the one in use. An AI whose best model KYUU does not know has its
// own default, which has no name.
func (c *dashboardChat) modelsOfLocked(engine string) (models []dashboard.ChatModel, used string) {
	list := c.models[engine]
	if len(list.models) == 0 {
		return nil, ""
	}
	if llm.Choose(firstNonEmpty(list.provider, engine), list.models, llm.Choice{}, llm.LevelNormal).Model == "" {
		models = append(models, dashboard.ChatModel{})
	}
	for _, m := range list.models {
		models = append(models, dashboard.ChatModel{ID: m.ID, Name: m.Name})
	}
	return models, c.choiceLocked(engine, llm.LevelNormal).Model
}

// SetModel chooses the model for new messages. An empty one goes back to the default.
func (c *dashboardChat) SetModel(ctx context.Context, id, _ string) error {
	c.mu.Lock()
	engine := c.engineLocked()
	c.mu.Unlock()
	c.loadModels(ctx, engine)
	c.mu.Lock()
	if id != "" && !slices.ContainsFunc(c.models[engine].models, func(m llm.Model) bool { return m.ID == id }) {
		c.mu.Unlock()
		return fmt.Errorf("%w: %s does not offer that", dashboard.ErrChatInvalid, engine)
	}
	if c.state.Picks == nil {
		c.state.Picks = make(map[string]chatPick)
	}
	c.state.Picks[engine] = chatPick{Model: id}
	c.mu.Unlock()
	return c.save()
}

// coder returns a coding CLI for work that is not part of a chat.
func (c *dashboardChat) coder(engine string) (llm.Client, error) {
	if engine != llm.ProviderClaudeCode && engine != llm.ProviderCodex || c.cfg.Global.NoLLM || c.cfg.Config == nil {
		return nil, nil
	}
	c.mu.Lock()
	cfg, vault := c.llmConfigLocked(engine), c.vault
	c.mu.Unlock()
	client := c.cfg.LLMClient
	if client == nil {
		var err error
		if client, err = llm.NewClient(cfg, vault, c.cfg.Global.HTTPClient); err != nil || client == nil {
			return nil, err
		}
	}
	return llm.WithChoice(client, func(level llm.Level) llm.Choice { return c.choice(engine, level) }), nil
}
