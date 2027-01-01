package app

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

const (
	chatSortDelay    = 500 * time.Millisecond
	chatSortInterval = time.Minute
	chatArchiveQuiet = 10 * time.Minute // nothing is put away while somebody may be reading it
	chatArchiveAfter = 7 * 24 * time.Hour
	maxNewIncidents  = 20 // the newest incidents get a conversation, so they cannot push out all others
)

const incidentTopic = dashboard.ChatTopicIncident + ":"

// watch keeps the conversations sorted until Close.
func (c *dashboardChat) watch() {
	ctx, cancel := context.WithCancel(c.cfg.ParentCtx)
	c.unwatch = cancel
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		timer := time.NewTimer(chatSortDelay)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-c.news:
				timer.Reset(chatSortDelay)
			case <-timer.C:
				if home, err := c.cfg.Home(ctx); err == nil {
					c.sort(home)
				}
				timer.Reset(chatSortInterval)
			}
		}
	}()
}

// noticed says that there is something new to sort.
func (c *dashboardChat) noticed() {
	select {
	case c.news <- struct{}{}:
	default:
	}
}

// sort gives every open incident a conversation, tells it about attacks that joined, and archives what is over.
// It asks no AI.
func (c *dashboardChat) sort(home dashboard.HomeResponse) {
	c.mu.Lock()
	defer c.mu.Unlock()
	attacks := make(map[string]dashboard.HomeIntrusion, len(home.Intrusions))
	for _, x := range home.Intrusions {
		attacks[x.ID] = x
	}
	of := c.incidentChatsLocked(home.Incidents)
	incidents := make(map[*dashboard.Chat]dashboard.HomeIncident, len(of))
	for i, in := range slices.Backward(home.Incidents) { // the newest ends up on top
		ch := of[in.ID]
		if ch == nil {
			if in.Handled || i >= maxNewIncidents {
				continue
			}
			ch = &dashboard.Chat{ChatSummary: dashboard.ChatSummary{ID: newChatID(), Group: dashboard.ChatGroupIncident}, Agents: make(map[string]dashboard.ChatAgent)}
		}
		incidents[ch] = in
		c.tellLocked(ch, in, attacks)
	}
	c.archiveLocked(home, incidents, attacks)
}

// incidentChatsLocked finds the conversation of each incident: the one that is about it, or one that told about an
// attack which belongs to it now.
func (c *dashboardChat) incidentChatsLocked(incidents []dashboard.HomeIncident) map[string]*dashboard.Chat {
	of := make(map[string]*dashboard.Chat)
	taken := make(map[*dashboard.Chat]bool)
	assign := func(match func(*dashboard.Chat, dashboard.HomeIncident) bool) {
		for _, in := range incidents {
			for _, ch := range c.state.Chats {
				if of[in.ID] == nil && !taken[ch] && strings.HasPrefix(ch.Topic, incidentTopic) && match(ch, in) {
					of[in.ID], taken[ch] = ch, true
				}
			}
		}
	}
	assign(func(ch *dashboard.Chat, in dashboard.HomeIncident) bool { return ch.Topic == incidentTopic+in.ID })
	assign(func(ch *dashboard.Chat, in dashboard.HomeIncident) bool {
		return slices.ContainsFunc(in.Intrusions, func(id string) bool { return slices.Contains(ch.Attacks, id) })
	})
	return of
}

// attackText says what x is. Who tries the fake login that lay on x.Host got into nothing with it, whether that comes from
// outside or from another server of the owner.
func attackText(key string, x dashboard.HomeIntrusion, more ...string) *dashboard.ChatText {
	if x.FromServer != "" {
		return copyText(key+"Own", append(more, "host", x.Host, "on", x.SeenOn, "from", x.FromServer)...)
	}
	if x.SeenOn != "" {
		return copyText(key+"Login", append(more, "ip", x.IP, "host", x.Host, "on", x.SeenOn)...)
	}
	return copyText(key, append(more, "ip", x.IP, "host", x.Host)...)
}

// tellLocked adds what is new about an incident to its conversation.
func (c *dashboardChat) tellLocked(ch *dashboard.Chat, in dashboard.HomeIncident, attacks map[string]dashboard.HomeIntrusion) {
	if topic, title := incidentTopic+in.ID, chatTitle(strings.Join(in.Hosts, ", ")); ch.Topic != topic || ch.Title != title {
		ch.Topic, ch.Title = topic, title
		c.touchLocked(ch.ID)
	}
	say := func(text *dashboard.ChatText) {
		c.addLocked(ch, dashboard.ChatMessage{Kind: dashboard.ChatKindLead, Text: text})
		ch.Archived, ch.Kept = false, false
		c.promoteLocked(ch)
	}
	// An attack that a person took out belongs to a conversation of its own.
	ch.Attacks = slices.DeleteFunc(ch.Attacks, func(id string) bool { return attacks[id].ID != "" && !slices.Contains(in.Intrusions, id) })
	var joined []dashboard.HomeIntrusion // oldest first
	for _, id := range slices.Backward(in.Intrusions) {
		if !slices.Contains(ch.Attacks, id) {
			joined = append(joined, attacks[id])
		}
	}
	if len(ch.Attacks) == 0 && len(joined) > 0 {
		x := joined[0]
		say(attackText("iFirst", x))
		ch.Attacks, joined = append(ch.Attacks, x.ID), joined[1:]
	}
	links := strings.Join(in.Why, ",")
	switch len(joined) {
	case 0:
	case 1:
		say(attackText("iJoined", joined[0], "links", links))
	default:
		say(copyText("iJoinedMany", "n", strconv.Itoa(len(joined)), "links", links))
	}
	for _, x := range joined {
		ch.Attacks = append(ch.Attacks, x.ID)
	}

	if in.Handled {
		ch.Over = true
		return
	}
	if !ch.Over {
		return
	}
	ch.Over = false
	// The steps of an attack start over when its decoy is used again.
	for _, id := range in.Intrusions {
		if x := attacks[id]; len(joined) == 0 && !slices.Contains(x.Steps, true) {
			say(attackText("iAgain", x))
			return
		}
	}
}

func (c *dashboardChat) archiveLocked(home dashboard.HomeResponse, incidents map[*dashboard.Chat]dashboard.HomeIncident, attacks map[string]dashboard.HomeIntrusion) {
	waiting := make(map[string]bool)
	for _, a := range home.Actions {
		waiting[a.ID] = a.Status == string(core.EnforcementPending)
	}
	for _, ch := range c.state.Chats {
		if ch.Running || ch.Archived || ch.Kept || slices.ContainsFunc(ch.Actions, func(id string) bool { return waiting[id] }) {
			continue
		}
		in, known := incidents[ch]
		if !known && strings.HasPrefix(ch.Topic, incidentTopic) && slices.ContainsFunc(ch.Attacks, func(id string) bool { return attacks[id].ID != "" }) {
			c.addLocked(ch, dashboard.ChatMessage{Kind: dashboard.ChatKindLead, Text: copyText("iMerged")})
			ch.Archived, ch.Attacks = true, nil // told again if a person takes them out
			continue
		}
		at, err := time.Parse(time.RFC3339, ch.UpdatedAt)
		age := c.now().Sub(at)
		if err != nil || age < chatArchiveQuiet {
			continue
		}
		over := age > chatArchiveAfter
		switch kind, id, _ := strings.Cut(ch.Topic, ":"); kind {
		case dashboard.ChatTopicIncident:
			over = !known || in.Handled
		case dashboard.ChatTopicAlert:
			over = over || home.Audit == "" && !slices.ContainsFunc(home.Alerts, func(a dashboard.HomeAlert) bool { return a.ID == id })
		case dashboard.ChatTopicFix:
			over = over || home.Audit == "" && len(home.Alerts) == 0
		}
		if over {
			ch.Archived = true
			c.touchLocked(ch.ID)
		}
	}
}

// Archive puts a conversation away or takes it out again.
func (c *dashboardChat) Archive(id string, on bool) (dashboard.Chat, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := c.findLocked(id)
	if ch == nil {
		return dashboard.Chat{}, dashboard.ErrChatNotFound
	}
	if on && ch.Running {
		return dashboard.Chat{}, dashboard.ErrChatBusy
	}
	ch.Archived, ch.Kept = on, !on
	c.touchLocked(id)
	return copyChat(ch), nil
}

// chatGroup sorts a conversation by its topic.
func chatGroup(topic string) string {
	switch kind, _, _ := strings.Cut(topic, ":"); kind {
	case dashboard.ChatTopicIncident, dashboard.ChatTopicIntrusion:
		return dashboard.ChatGroupIncident
	case dashboard.ChatTopicFix, dashboard.ChatTopicAlert:
		return dashboard.ChatGroupFix
	case dashboard.ChatTopicCheck:
		return dashboard.ChatGroupCheck
	default:
		return dashboard.ChatGroupTalk
	}
}

// about returns the incident that the conversation of the run belongs to, if any.
func (r *chatRun) about(home dashboard.HomeResponse) string {
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	ch := r.c.findLocked(r.id)
	if ch == nil {
		return ""
	}
	id, ok := strings.CutPrefix(ch.Topic, incidentTopic)
	if !ok {
		return ""
	}
	// An incident has the ID of its first attack, which can have become part of another one since.
	if x, known := intrusionByID(home, id); known && x.Incident != "" {
		return x.Incident
	}
	return id
}

// openAttacks returns the intrusions of an incident that nobody has dealt with, newest first.
func openAttacks(home dashboard.HomeResponse, id string) []dashboard.HomeIntrusion {
	var out []dashboard.HomeIntrusion
	for _, x := range home.Intrusions {
		if x.Incident == id && slices.Contains(x.Steps, false) {
			out = append(out, x)
		}
	}
	return out
}
