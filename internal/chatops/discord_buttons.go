package chatops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

const (
	discordAnswerWithin = 3 * time.Second // the first answer to a click
	discordEditWithin   = time.Minute     // the result, with every try
	discordEditAtEnd    = 5 * time.Second // the same, once KYUU ends
)

// discordMessage is a message of the bot, as Discord sends it with a click on one of its buttons.
type discordMessage struct {
	ID         string                   `json:"id"`
	Embeds     []notifiers.DiscordEmbed `json:"embeds"`
	Components []notifiers.DiscordRow   `json:"components"`
}

// discordCard is a message while clicks on it are under way. Each of them shows what the others did too.
type discordCard struct {
	msg     discordMessage // as it was before the first of them
	presses []*discordPress
	open    int
	edit    sync.Mutex
}

// discordPress is one of the clicks: the button, and what the message says about it.
type discordPress struct {
	button, text string
	back         bool // the button is good for another click
}

// discordButtonGroup tells which buttons go together: Approve and Deny do.
func discordButtonGroup(customID string) string {
	action, about, _ := strings.Cut(customID, "|")
	if action == notifiers.ActionEnforceDeny {
		action = notifiers.ActionEnforceApprove
	}
	return action + "|" + about
}

var discordUser = regexp.MustCompile(`\bdiscord:([0-9]{5,20})\b`)

// show returns the message with what came of the clicks, and with the buttons that are left.
func (c *discordCard) show(l wording.Lang) *DiscordInteractionData {
	embeds := slices.Clone(c.msg.Embeds)
	if len(embeds) == 0 {
		embeds = []notifiers.DiscordEmbed{{}}
	}
	gone := map[string]bool{}
	for _, p := range c.presses {
		gone[discordButtonGroup(p.button)] = !p.back
		if p.text != "" {
			text := discordUser.ReplaceAllString(notifiers.EscapeDiscord(notifiers.CleanCopy(p.text)), "<@$1>")
			embeds[0] = embeds[0].AddLine(l.Say("result", nil), text)
		}
	}
	left := []notifiers.DiscordRow{}
	for _, row := range c.msg.Components {
		row.Components = slices.DeleteFunc(slices.Clone(row.Components), func(b notifiers.DiscordButton) bool { return gone[discordButtonGroup(b.CustomID)] })
		if len(row.Components) > 0 {
			left = append(left, row)
		}
	}
	return &DiscordInteractionData{Embeds: embeds, Components: &left, AllowedMentions: map[string][]string{"parse": {}}}
}

// discordPresses are the clicks whose work is under way.
type discordPresses struct {
	mu    sync.Mutex
	cards map[string]*discordCard // by the ID of the message
	busy  map[string]bool         // what a button is about
	seen  map[string]time.Time    // clicks by their ID, which Discord uses once, and buttons that did their work

	work    sync.WaitGroup
	stopped chan struct{} // closed by Close
	closed  bool
}

// take starts a click. It returns no card where somebody works on what the button is about, or where that is done.
func (d *discordPresses) take(inter discordInteraction, p press, text string, now time.Time) (card *discordCard, click *discordPress, done bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.busy == nil {
		d.cards, d.busy, d.seen = make(map[string]*discordCard), make(map[string]bool), make(map[string]time.Time)
	}
	for id, at := range d.seen {
		if now.Sub(at) > 2*DiscordMaxTimestampSkew {
			delete(d.seen, id)
		}
	}
	if _, done := d.seen[discordDone(inter)]; done {
		return nil, nil, true
	}
	if _, again := d.seen[inter.ID]; again || d.busy[p.value] {
		return nil, nil, false
	}
	d.seen[inter.ID], d.busy[p.value] = now, true
	card = d.cards[inter.Message.ID]
	if card == nil {
		card = &discordCard{msg: *inter.Message}
		d.cards[inter.Message.ID] = card
	}
	click = &discordPress{button: inter.Data.CustomID, text: text}
	card.open++
	card.presses = append(card.presses, click)
	return card, click, false
}

// discordDone is what seen holds for a button that did its work. A click that was on its way comes after it.
func discordDone(inter discordInteraction) string {
	return inter.Message.ID + " " + inter.Data.CustomID
}

func (d *discordPresses) finish(inter discordInteraction, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.seen[discordDone(inter)] = now
}

// set changes what a card says about a click.
func (d *discordPresses) set(click *discordPress, text string, back bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	click.text, click.back = text, back
}

func (d *discordPresses) show(card *discordCard, l wording.Lang) *DiscordInteractionData {
	d.mu.Lock()
	defer d.mu.Unlock()
	return card.show(l)
}

// release ends a click whose result is in the message.
func (d *discordPresses) release(card *discordCard, p press) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.busy, p.value)
	if card.open--; card.open == 0 {
		delete(d.cards, card.msg.ID)
	}
}

// begin does work beside the caller, until ctx or the bot ends.
func (d *discordPresses) begin(ctx context.Context, work func(context.Context)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	if d.stopped == nil {
		d.stopped = make(chan struct{})
	}
	stopped := d.stopped
	d.work.Go(func() {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			select {
			case <-stopped:
				cancel()
			case <-ctx.Done():
			}
		}()
		work(ctx)
	})
}

// Close ends the work of clicks and waits for it. The store and the ledger have to stay open until then.
func (b *DiscordBot) Close() {
	d := &b.presses
	d.mu.Lock()
	if !d.closed && d.stopped != nil {
		close(d.stopped)
	}
	d.closed = true
	d.mu.Unlock()
	d.work.Wait()
}

// pressed answers a click on a button. The first answer takes the button away, so that nobody presses it twice, and rest
// does the work and puts the result into the message. When that failed, the button comes back.
func (b *DiscordBot) pressed(ctx context.Context, inter discordInteraction) (DiscordInteractionResponse, func(ctx context.Context, sent error)) {
	l := wording.Of(b.Language)
	if b.Authorizer == nil || b.Authorizer.Ledger == nil {
		return ephemeralTextResponse(l.Say("noLedger", nil)), nil
	}
	now := time.Now
	if b.NowFunc != nil {
		now = b.NowFunc
	}
	act := actions{
		platform: "discord", authorizer: b.Authorizer, callbacks: b.Callbacks, allowlistTTL: b.AllowlistTTL, lang: l,
		now: func() time.Time { return now().UTC() },
	}
	p := press{userID: inter.actorID(), channelID: inter.ChannelID}
	p.actionID, p.value, _ = strings.Cut(inter.Data.CustomID, "|")
	switch {
	case !act.knows(p.actionID) || inter.Message == nil:
		return ephemeralTextResponse(l.Say("unknownAction", nil)), nil
	case !b.Authorizer.IsAllowed("discord", p.userID):
		text, _ := act.run(ctx, p) // records the refusal
		return ephemeralTextResponse(text), nil
	}
	who := l.Say("by", wording.Vars{"who": "discord:" + p.userID})
	card, click, done := b.presses.take(inter, p, wording.Join(l.Say("working", nil), who), now())
	if done {
		return ephemeralTextResponse(l.Say("handled", nil)), nil
	}
	if card == nil {
		return ephemeralTextResponse(l.Say("busy", nil)), nil
	}
	first := DiscordInteractionResponse{Type: DiscordResponseUpdateMessage, Data: b.presses.show(card, l)}
	return first, func(ctx context.Context, sent error) {
		defer b.presses.release(card, p)
		if sent != nil {
			// Whoever pressed the button sees that it failed, so nothing is done.
			b.presses.set(click, "", true)
			var said *discordStatus
			if !errors.As(sent, &said) || said.status >= http.StatusInternalServerError { // Discord may have taken the answer
				b.edit(ctx, inter, card, l)
			}
			return
		}
		text, err := act.run(ctx, p)
		if !errors.Is(err, ErrAlreadyHandled) {
			text = wording.Join(text, who)
		}
		if err == nil && !decides(p.actionID) { // the engine knows about requests
			b.presses.finish(inter, now())
		}
		b.presses.set(click, text, err != nil && act.canRetry(ctx, p, err))
		b.edit(ctx, inter, card, l)
	}
}

func (a actions) knows(actionID string) bool {
	return decides(actionID) || slices.Contains([]string{
		notifiers.ActionCreateGitHubIssue, notifiers.ActionCreateLinearIssue, notifiers.ActionCreateIssue, notifiers.ActionApproveCFBlock, notifiers.ActionAllowlist,
	}, actionID)
}

func decides(actionID string) bool {
	return actionID == notifiers.ActionEnforceApprove || actionID == notifiers.ActionEnforceDeny
}

// canRetry reports whether a button that failed is still good for something.
func (a actions) canRetry(ctx context.Context, p press, err error) bool {
	if errors.Is(err, ErrAlreadyHandled) {
		return false
	}
	if !decides(p.actionID) {
		return true
	}
	d, err := a.decision(context.WithoutCancel(ctx), p.value)
	return err != nil || !d.Over
}

// discordStatus is an answer of Discord other than success.
type discordStatus struct {
	status, code int
	wait         time.Duration
}

func (e *discordStatus) Error() string {
	return fmt.Sprintf("chatops(discord): status %d, code %d", e.status, e.code)
}

// send makes one request to the REST API of Discord. auth is for those that need the token of the bot.
func (b *DiscordBot) send(ctx context.Context, method, path, auth string, body any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, b.apiBase()+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", notifiers.DiscordUserAgent)
	if auth != "" {
		req.Header.Set("Authorization", "Bot "+auth)
	}
	resp, err := b.httpClient().Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) { // the address holds the token of the click
			err = u.Err
		}
		return fmt.Errorf("chatops(discord): %w", err)
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	var said struct {
		Code       int     `json:"code"`
		RetryAfter float64 `json:"retry_after"` // seconds
	}
	_ = json.Unmarshal(answer, &said)
	return &discordStatus{status: resp.StatusCode, code: said.Code, wait: time.Duration(said.RetryAfter * float64(time.Second))}
}

// answer sends the first answer to an interaction that came over the gateway, and then does the work.
func (b *DiscordBot) answer(ctx context.Context, inter discordInteraction) {
	first, rest := b.HandleInteraction(ctx, inter)
	soon, cancel := context.WithTimeout(ctx, discordAnswerWithin)
	defer cancel()
	err := b.send(soon, http.MethodPost, "/interactions/"+url.PathEscape(inter.ID)+"/"+url.PathEscape(inter.Token)+"/callback", "", first)
	if rest != nil {
		rest(ctx, err)
	}
}

// edit puts the result into the message whose button was pressed. The token of a click lasts 15 minutes; after that the bot
// edits its message as itself.
func (b *DiscordBot) edit(ctx context.Context, inter discordInteraction, card *discordCard, l wording.Lang) {
	card.edit.Lock() // the last edit has the results of all clicks
	defer card.edit.Unlock()
	data := b.presses.show(card, l)
	ending := ctx
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), discordEditWithin)
	defer cancel()
	defer context.AfterFunc(ending, func() { time.AfterFunc(discordEditAtEnd, cancel) })()
	for wait := time.Second; ; wait *= 2 {
		err := b.send(ctx, http.MethodPatch, "/webhooks/"+url.PathEscape(inter.ApplicationID)+"/"+url.PathEscape(inter.Token)+"/messages/@original", "", data)
		if err == nil {
			return
		}
		if token, terr := notifiers.ResolveVaultSecret(b.Vault, b.BotTokenVaultRef); terr == nil && wait > time.Second {
			if err = b.send(ctx, http.MethodPatch, "/channels/"+url.PathEscape(inter.ChannelID)+"/messages/"+url.PathEscape(inter.Message.ID), token, data); err == nil {
				return
			}
		}
		var said *discordStatus
		if errors.As(err, &said) && said.status == http.StatusBadRequest {
			return
		}
		pause := wait
		if said != nil {
			pause = max(wait, said.wait)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}
