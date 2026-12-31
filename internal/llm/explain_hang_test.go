package llm

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

type answerFunc func(context.Context) (string, error)

func (f answerFunc) Complete(ctx context.Context, _ CompletionRequest) (CompletionResponse, error) {
	text, err := f(ctx)
	return CompletionResponse{Content: text}, err
}

func (f answerFunc) Provider() string { return "ollama" }
func (f answerFunc) Model() string    { return "test" }

// Nobody waits long for an AI: a round ends after two questions without an answer, and in any case after its time.
func TestExplainGivesUpSoon(t *testing.T) {
	one, all := explainOne, explainAll
	t.Cleanup(func() { explainOne, explainAll = one, all })
	explainOne, explainAll = 20*time.Millisecond, 100*time.Millisecond

	var found []core.Finding
	for i := range 30 {
		found = append(found, core.Finding{Fingerprint: fmt.Sprintf("%02d%062d", i, 0), RuleID: "zt02.test", Title: "Port open", Severity: core.RiskHigh, Status: core.StatusNew})
	}
	const good = `{"template_id":"","explanation":"The port is open."}`
	asked := 0
	for name, c := range map[string]struct {
		answer    answerFunc
		most      int
		explained bool
	}{
		"hangs": {func(ctx context.Context) (string, error) { <-ctx.Done(); return "", ctx.Err() }, 2, false},
		"fails": {func(context.Context) (string, error) { return "", errors.New("status 503") }, 2, false},
		"slow":  {func(context.Context) (string, error) { time.Sleep(15 * time.Millisecond); return good, nil }, 8, true},
		"hangs at first": {func(ctx context.Context) (string, error) {
			if asked == 1 {
				<-ctx.Done()
				return "", ctx.Err()
			}
			return good, nil
		}, 30, true},
	} {
		asked = 0
		e := NewExplainer(ExplainerConfig{LLM: core.LLMConfig{Provider: "ollama"}, Client: answerFunc(func(ctx context.Context) (string, error) {
			asked++
			return c.answer(ctx)
		})})
		said := 0
		began := time.Now()
		used := e.Explain(t.Context(), found, began, func(f core.Finding) {
			if said++; f.AIExplanation == "" {
				t.Errorf("%s: a finding without an explanation", name)
			}
		})
		if asked > c.most || c.explained && asked < 3 || used != c.explained || said > 0 != c.explained || time.Since(began) > time.Second {
			t.Errorf("%s: asked %d times, used %v, %d explained after %v", name, asked, used, said, time.Since(began))
		}
		if name != "hangs" {
			continue
		}
		before := asked
		e.Explain(t.Context(), found, began, func(core.Finding) {})
		if e.ExplainIntrusion(t.Context(), core.IntrusionAlert{}, began); asked != before {
			t.Error("an alert or the next round waits for an AI that hangs")
		}
	}
}
