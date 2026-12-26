package notifiers

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

const (
	// DiscordAPIBase is the REST API of Discord.
	DiscordAPIBase = "https://discord.com/api/v10"
	// DiscordUserAgent has the form that the API asks for.
	DiscordUserAgent = "DiscordBot (https://github.com/Link2theWorld/kyuu, 10)"
)

// DiscordEmbed is the body of a Discord message.
type DiscordEmbed struct {
	Title       string              `json:"title,omitempty"`
	Description string              `json:"description,omitempty"`
	Color       *int                `json:"color,omitempty"`
	Fields      []DiscordEmbedField `json:"fields,omitempty"`
	Footer      *DiscordEmbedFooter `json:"footer,omitempty"`
}

// DiscordEmbedField holds one embed key-value entry.
type DiscordEmbedField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

// DiscordEmbedFooter holds optional embed footer text.
type DiscordEmbedFooter struct {
	Text string `json:"text"`
}

func (e DiscordEmbed) size() int {
	n := utf16Len(e.Title) + utf16Len(e.Description)
	for _, f := range e.Fields {
		n += utf16Len(f.Name) + utf16Len(f.Value)
	}
	if e.Footer != nil {
		n += utf16Len(e.Footer.Text)
	}
	return n
}

// Fit cuts an embed to the limits of Discord. It drops fields before the last ones, of which keep stay, and says in the
// footer how many. room is left for text that comes later.
func (e DiscordEmbed) Fit(keep, room int) DiscordEmbed {
	e.Title = cutText(e.Title, maxDiscordTitle, utf16Len)
	e.Description = cutText(e.Description, maxDiscordAbout, utf16Len)
	if e.Footer != nil {
		e.Footer = &DiscordEmbedFooter{Text: cutText(e.Footer.Text, maxDiscordFooter, utf16Len)}
	}
	all := make([]DiscordEmbedField, len(e.Fields))
	for i, f := range e.Fields {
		all[i] = DiscordEmbedField{Name: cutText(f.Name, maxDiscordName, utf16Len), Value: cutText(f.Value, maxDiscordValue, utf16Len), Inline: f.Inline}
	}
	most, fields, footer := maxDiscordMessage-room, maxDiscordFields-(room+maxDiscordValue-1)/maxDiscordValue, e.Footer
	first, last := all[:len(all)-keep], all[len(all)-keep:]
	for n := max(0, min(len(first), fields-keep)); ; n-- {
		e.Fields = append(first[:n:n], last...)
		if gone := len(first) - n; gone > 0 {
			e.Footer = &DiscordEmbedFooter{Text: fmt.Sprintf("+%d", gone)}
			if footer != nil {
				e.Footer.Text = cutText(e.Footer.Text+" · "+footer.Text, maxDiscordFooter, utf16Len)
			}
		}
		if e.size() <= most {
			return e
		}
		if n == 0 {
			e.Description = cutText(e.Description, max(0, utf16Len(e.Description)-(e.size()-most)), utf16Len)
			return e
		}
	}
}

// NewDiscordEmbed puts a message into the one embed that a webhook and a bot send alike, with room for more text in it.
func NewDiscordEmbed(r RenderedNotification, room int) DiscordEmbed {
	e := DiscordEmbed{
		Title:       EscapeDiscord(r.Title),
		Description: EscapeDiscord(strings.Join(r.SummaryLines, "\n")),
		Color:       r.DiscordColor,
	}
	for _, f := range r.Fields {
		if strings.TrimSpace(f.Name) == "" || strings.TrimSpace(f.Value) == "" {
			continue // Discord refuses the whole message for it
		}
		e.Fields = append(e.Fields, DiscordEmbedField{Name: EscapeDiscord(f.Name), Value: EscapeDiscord(f.Value), Inline: f.Inline})
	}
	if r.Footer != "" {
		e.Footer = &DiscordEmbedFooter{Text: r.Footer}
	}
	switch {
	case r.ActionsLine == "":
		return e.Fit(0, room)
	case len(r.ShowCommands) > 0:
		e.Fields = append(e.Fields, DiscordEmbedField{Name: r.ActionsLabel, Value: "`" + strings.Join(r.ShowCommands, "`\n`") + "`"})
	default:
		e.Fields = append(e.Fields, DiscordEmbedField{Name: r.ActionsLabel, Value: EscapeDiscord(r.ActionsLine)})
	}
	return e.Fit(1, room)
}

// AddLine puts a line under a name into the last field, and drops the oldest lines there when they get too many.
func (e DiscordEmbed) AddLine(name, line string) DiscordEmbed {
	e.Fields = slices.Clone(e.Fields)
	if n := len(e.Fields); n > 0 && e.Fields[n-1].Name == name {
		line = e.Fields[n-1].Value + "\n" + line
		e.Fields = e.Fields[:n-1]
	}
	for utf16Len(line) > maxDiscordValue && strings.Contains(line, "\n") {
		_, line, _ = strings.Cut(line, "\n")
	}
	e.Fields = append(e.Fields, DiscordEmbedField{Name: name, Value: line})
	return e.Fit(1, 0)
}

// DiscordRow is a row of buttons under a message.
type DiscordRow struct {
	Type       int             `json:"type"` // 1
	Components []DiscordButton `json:"components"`
}

// DiscordButton is a button. Its custom_id is what it does, a "|" and what that is about, at most 100 characters.
type DiscordButton struct {
	Type     int    `json:"type"`  // 2
	Style    int    `json:"style"` // 2, neither recommended nor a warning
	Label    string `json:"label"`
	CustomID string `json:"custom_id"`
}

const (
	maxDiscordRows     = 5 // of a message
	maxDiscordCustomID = 100

	// DiscordResultRoom is what a message with buttons has left for a field with the results.
	DiscordResultRoom = maxDiscordValue + 40
)

// Kinds of buttons that a Discord channel can put under messages.
var discordButtonKinds = []string{"approve", "github", "linear", "allowlist", "cloudflare"}

// parseDiscordButtons reads options.buttons: "true" for the answers to requests, as in Slack, or a list of kinds.
func parseDiscordButtons(option string) (map[string]bool, error) {
	kinds := make(map[string]bool)
	for _, kind := range strings.Split(strings.ToLower(option), ",") {
		switch kind = strings.TrimSpace(kind); {
		case kind == "", kind == "false":
		case kind == "true":
			kinds["approve"] = true
		case slices.Contains(discordButtonKinds, kind):
			kinds[kind] = true
		default:
			return nil, fmt.Errorf("notifiers(discord): options.buttons: %q is not true or one of %s", kind, strings.Join(discordButtonKinds, ", "))
		}
	}
	return kinds, nil
}

func discordButtons(ev core.NotificationEvent, kinds map[string]bool, minimal bool) []DiscordRow {
	l := wording.Of(ev.Language)
	var rows []DiscordRow
	row := func(buttons ...DiscordButton) {
		var out []DiscordButton
		for _, b := range buttons {
			if b.CustomID != "" && len(b.CustomID) <= maxDiscordCustomID {
				b.Type, b.Style, b.Label = 2, 2, cutText(b.Label, 80, utf16Len)
				out = append(out, b)
			}
		}
		if len(out) > 0 && len(rows) < maxDiscordRows {
			rows = append(rows, DiscordRow{Type: 1, Components: out})
		}
	}
	button := func(kind, label, action, value string) DiscordButton {
		if !kinds[kind] || value == "" {
			return DiscordButton{}
		}
		return DiscordButton{Label: label, CustomID: action + "|" + value}
	}
	about := func(f core.Finding, name string) {
		if f.Fingerprint == "" {
			return
		}
		row(
			button("github", l.Say("createIssue", nil)+name, ActionCreateGitHubIssue, f.Fingerprint),
			button("linear", l.Say("syncLinear", nil)+name, ActionCreateLinearIssue, f.Fingerprint),
			button("allowlist", l.Say("allowlist", nil)+name, ActionAllowlist, f.Fingerprint+":30d"),
		)
	}
	switch {
	case ev.Kind == core.NotifyEnforcement && ev.Enforcement != nil && ev.Enforcement.Event == core.NoticePending && core.IsEnforcementID(ev.Enforcement.AnswerID()):
		row(
			button("approve", l.Say("approve", nil), ActionEnforceApprove, ev.Enforcement.AnswerID()),
			button("approve", l.Say("deny", nil), ActionEnforceDeny, ev.Enforcement.AnswerID()),
		)
	case ev.Kind == core.NotifyLiveFinding && ev.Finding != nil:
		about(*ev.Finding, "")
	case ev.Kind == core.NotifyAuditSummary && ev.Report != nil:
		for _, f := range ev.Report.PushFindings {
			about(f, " · "+f.ShortID())
		}
	case ev.Kind == core.NotifyIntrusionAlert && ev.Intrusion != nil && !minimal:
		if ip, err := netip.ParseAddr(strings.TrimSpace(ev.Intrusion.Event.SourceIP)); err == nil {
			row(button("cloudflare", l.Say("blockEdge", nil), ActionApproveCFBlock, TruncateRunes(ev.Intrusion.ID, 16)+"|"+ip.WithZone("").String()))
		}
	}
	return rows
}
