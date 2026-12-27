package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

const askPermitTimeout = 10 * time.Minute

type askWaiter struct {
	ch    chan bool
	actor string // who answered
}

// permit asks the working mode in effect whether the team may run act. Only an ask waits on a person.
func (r *chatRun) permit(ctx context.Context, act core.AgentAct, tool, server string) (bool, error) {
	tool = core.SanitizeUntrustedText(tool, 80)
	server = core.SanitizeUntrustedText(server, 120)
	mode, verdict := r.judge(ctx, act)
	switch verdict {
	case core.VerdictAllow:
		if err := r.logPermit(act, tool, server, mode, "allow", r.actor); err != nil {
			return false, err
		}
		return true, nil
	case core.VerdictRefuse:
		return false, nil
	}

	sem := r.c.askTurn(r.id)
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return false, ctx.Err()
	}
	// Another question held the turn. The mode or the switch may have moved on since.
	mode, verdict = r.judge(ctx, act)
	switch verdict {
	case core.VerdictAllow:
		if err := r.logPermit(act, tool, server, mode, "allow", r.actor); err != nil {
			return false, err
		}
		return true, nil
	case core.VerdictRefuse:
		return false, nil
	}

	ask := &dashboard.ChatAsk{
		ID: newAskID(), Tool: tool, Server: server, Act: string(act),
		Cost: "costChange", State: dashboard.ChatAskWaiting,
	}
	w := &askWaiter{ch: make(chan bool, 1)}
	key := r.id + "/" + ask.ID
	r.c.mu.Lock()
	if r.c.askWaiters == nil {
		r.c.askWaiters = make(map[string]*askWaiter)
	}
	r.c.askWaiters[key] = w
	r.c.mu.Unlock()
	defer func() {
		r.c.mu.Lock()
		delete(r.c.askWaiters, key)
		r.c.mu.Unlock()
	}()

	r.post(dashboard.ChatMessage{Kind: dashboard.ChatKindAsk, Ask: ask})
	r.agent(chatRoleLead, dashboard.ChatAgentAsk, "")

	answered := func(yes bool) (bool, error) {
		allowed := yes && ctx.Err() == nil
		if allowed {
			// A yes given before a switch to read only does not run the tool.
			mode = r.c.agentMode(context.WithoutCancel(ctx))
			allowed = core.JudgeAgentAct(mode, act) != core.VerdictRefuse
		}
		state, answer := dashboard.ChatAskNo, "no"
		if allowed {
			state, answer = dashboard.ChatAskYes, "yes"
		}
		r.c.settleAsk(r.id, ask.ID, state)
		if err := r.logPermit(act, tool, server, mode, answer, w.actor); err != nil {
			return false, err
		}
		return allowed, nil
	}

	timeout := r.c.cfg.AskTimeout
	if timeout <= 0 {
		timeout = askPermitTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case yes := <-w.ch:
		return answered(yes)
	case <-timer.C:
		state := r.c.settleAsk(r.id, ask.ID, dashboard.ChatAskOver)
		if state != dashboard.ChatAskOver { // an answer landed with the timer
			return answered(state == dashboard.ChatAskYes)
		}
		if err := r.logPermit(act, tool, server, mode, "no", ""); err != nil {
			return false, err
		}
		return false, nil
	case <-ctx.Done():
		state := r.c.settleAsk(r.id, ask.ID, dashboard.ChatAskOver)
		if state != dashboard.ChatAskOver {
			return answered(state == dashboard.ChatAskYes)
		}
		_ = r.logPermit(act, tool, server, mode, "no", "")
		return false, ctx.Err()
	}
}

func (r *chatRun) judge(ctx context.Context, act core.AgentAct) (string, core.AgentVerdict) {
	mode := r.c.agentMode(ctx)
	return mode, core.JudgeAgentAct(mode, act)
}

// agentMode is the working mode in effect now, or the configured one where nothing keeps it.
func (c *dashboardChat) agentMode(ctx context.Context) string {
	raw := core.EnforcementModeObserve
	if e := c.modeKeeper(); e != nil {
		m, err := e.EffectiveMode(ctx)
		if err != nil {
			return raw
		}
		raw = string(m)
	} else if c.cfg.Config != nil {
		raw = c.cfg.Config.Enforcement.Mode
	}
	mode, err := core.NormalizeEnforcementMode(raw)
	if err != nil {
		return core.EnforcementModeObserve
	}
	return mode
}

func newAskID() string {
	var suffix [6]byte
	_, _ = rand.Read(suffix[:])
	return "a" + hex.EncodeToString(suffix[:])
}

func (c *dashboardChat) askTurn(chatID string) chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.askTurns == nil {
		c.askTurns = make(map[string]chan struct{})
	}
	sem := c.askTurns[chatID]
	if sem == nil {
		sem = make(chan struct{}, 1)
		c.askTurns[chatID] = sem
	}
	return sem
}

// settleAsk moves a question out of waiting when it is still there and returns its state.
func (c *dashboardChat) settleAsk(chatID, askID, state string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := c.findLocked(chatID)
	if ch == nil {
		return ""
	}
	for i := range ch.Messages {
		m := &ch.Messages[i]
		if m.Kind != dashboard.ChatKindAsk || m.Ask == nil || m.Ask.ID != askID {
			continue
		}
		if m.Ask.State == dashboard.ChatAskWaiting {
			m.Ask.State = state
			c.touchLocked(chatID)
		}
		if lead, ok := ch.Agents[chatRoleLead]; ok && lead.State == dashboard.ChatAgentAsk {
			lead.State = dashboard.ChatAgentWork
			ch.Agents[chatRoleLead] = lead
			c.touchLocked(chatID)
		}
		return m.Ask.State
	}
	return ""
}

func (r *chatRun) logPermit(act core.AgentAct, tool, server, mode, answer, actor string) error {
	if r.c.cfg.Ledger == nil || act == core.ActLook { // no mode forbids a look
		return nil
	}
	actor = firstNonEmpty(actor, r.actor, "unknown")
	_, err := r.c.cfg.Ledger.Append("agent.permit", actor, firstNonEmpty(server, tool, string(act)), map[string]string{
		"act": string(act), "tool": tool, "server": server, "mode": mode, "answer": answer, "actor": actor,
	})
	return err
}

// AnswerAsk records a person's answer to a question in a conversation and wakes whoever waits on it.
func (c *dashboardChat) AnswerAsk(_ context.Context, chatID, askID string, yes bool, actor string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := c.findLocked(chatID)
	if ch == nil {
		return dashboard.ErrChatNotFound
	}
	for i := range ch.Messages {
		m := &ch.Messages[i]
		if m.Kind != dashboard.ChatKindAsk || m.Ask == nil || m.Ask.ID != askID {
			continue
		}
		if m.Ask.State != dashboard.ChatAskWaiting {
			return fmt.Errorf("%w: the question is no longer waiting", dashboard.ErrChatInvalid)
		}
		m.Ask.State = dashboard.ChatAskYes
		if !yes {
			m.Ask.State = dashboard.ChatAskNo
		}
		c.touchLocked(chatID)
		if w := c.askWaiters[chatID+"/"+askID]; w != nil {
			w.actor = actor
			w.ch <- yes
		}
		return nil
	}
	return dashboard.ErrChatNotFound
}
