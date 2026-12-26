package notifiers

import (
	"fmt"
	"strings"
)

type discordEmbed struct {
	Title       string              `json:"title"`
	Description string              `json:"description,omitempty"`
	Color       *int                `json:"color,omitempty"`
	Fields      []discordEmbedField `json:"fields,omitempty"`
	Footer      *discordEmbedFooter `json:"footer,omitempty"`
}

type discordEmbedField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

type discordEmbedFooter struct {
	Text string `json:"text"`
}

func (e discordEmbed) size() int {
	n := utf16Len(e.Title) + utf16Len(e.Description)
	for _, f := range e.Fields {
		n += utf16Len(f.Name) + utf16Len(f.Value)
	}
	if e.Footer != nil {
		n += utf16Len(e.Footer.Text)
	}
	return n
}

// newDiscordEmbed puts a message into the one embed that a webhook and a bot send alike. What does not fit is left out from
// the end, and the footer says how much.
func newDiscordEmbed(r RenderedNotification) discordEmbed {
	text := func(s string, most int) string { return cutText(escapeDiscord(s), most, utf16Len) }
	e := discordEmbed{
		Title:       text(r.Title, maxDiscordTitle),
		Description: text(strings.Join(r.SummaryLines, "\n"), maxDiscordAbout),
		Color:       r.DiscordColor,
	}
	var actions []discordEmbedField
	switch {
	case r.ActionsLine == "":
	case len(r.ShowCommands) > 0:
		actions = []discordEmbedField{{Name: r.ActionsLabel, Value: cutText("`"+strings.Join(r.ShowCommands, "`\n`")+"`", maxDiscordValue, utf16Len)}}
	default:
		actions = []discordEmbedField{{Name: r.ActionsLabel, Value: text(r.ActionsLine, maxDiscordValue)}}
	}
	if r.Footer != "" {
		e.Footer = &discordEmbedFooter{Text: cutText(r.Footer, maxDiscordFooter, utf16Len)}
	}
	fields := make([]discordEmbedField, 0, len(r.Fields))
	for _, f := range r.Fields {
		fields = append(fields, discordEmbedField{Name: text(f.Name, maxDiscordName), Value: text(f.Value, maxDiscordValue), Inline: f.Inline})
	}
	for keep := min(len(fields), maxDiscordFields-len(actions)); ; keep-- {
		e.Fields = append(fields[:keep:keep], actions...)
		if left := len(fields) - keep; left > 0 && r.Footer == "" {
			e.Footer = &discordEmbedFooter{Text: fmt.Sprintf("+%d", left)}
		}
		if e.size() <= maxDiscordMessage {
			return e
		}
		if keep == 0 {
			e.Description = cutText(e.Description, max(0, utf16Len(e.Description)-(e.size()-maxDiscordMessage)), utf16Len)
			return e
		}
	}
}
