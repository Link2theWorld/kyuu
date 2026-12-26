package notifiers

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf16"
)

// Limits of the channels, from their documentation.
const (
	maxTelegramText   = 4096 // UTF-16 units
	maxNtfyBody       = 4096 // bytes, longer ones become a file
	maxSlackHeader    = 150
	maxSlackSection   = 3000
	maxSlackBlocks    = 50
	maxSlackText      = 40000
	maxDiscordTitle   = 256
	maxDiscordAbout   = 4096
	maxDiscordName    = 256
	maxDiscordValue   = 1024
	maxDiscordFooter  = 2048
	maxDiscordFields  = 25
	maxDiscordMessage = 6000 // all texts of the embeds together
)

func byteLen(s string) int { return len(s) }

// utf16Len counts as Telegram and Discord do: most emoji are two.
func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

// cutText shortens s to most units of size, at the end of a character.
func cutText(s string, most int, size func(string) int) string {
	if size(s) <= most {
		return s
	}
	end, used := 0, size("...")
	for i, r := range s {
		if used += size(string(r)); used > most {
			break
		}
		end = i + len(string(r))
	}
	return strings.TrimRight(s[:end], " \n") + "..."
}

// fitText shortens a message to most units of size. The last lines go first and "+n" takes their place, but those with a
// command stay, for they say how to answer.
func fitText(text string, most int, size func(string) int) string {
	if size(text) <= most {
		return text
	}
	lines, gone, at := strings.Split(text, "\n"), 0, 0
	for i := len(lines) - 1; i > 0; i-- {
		if strings.Contains(lines[i], "kyuu ") {
			continue
		}
		lines, gone, at = append(lines[:i], lines[i+1:]...), gone+1, i
		more := append(append(append([]string{}, lines[:at]...), fmt.Sprintf("+%d", gone)), lines[at:]...)
		if short := strings.Join(more, "\n"); size(short) <= most {
			return short
		}
	}
	return cutText(strings.Join(lines, "\n"), most, size)
}

var slackEscapes = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// EscapeSlack keeps text from being read as a link or a mention.
func EscapeSlack(s string) string { return slackEscapes.Replace(s) }

var discordEscapes = strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "~", `\~`, "|", `\|`, "](", `]\(`, "<", `\<`)

var webAddress = regexp.MustCompile(`https?://[^\s<>]+`)

// EscapeDiscord keeps text from being read as Markdown, a mention or a masked link. What stands between backticks is
// shown as it is, and an address stays one.
func EscapeDiscord(s string) string {
	parts := strings.Split(s, "`")
	step := 2
	if len(parts)%2 == 0 { // an odd backtick starts nothing
		step = 1
	}
	for i := 0; i < len(parts); i += step {
		var out strings.Builder
		rest := parts[i]
		for _, at := range webAddress.FindAllStringIndex(parts[i], -1) {
			before := len(parts[i]) - len(rest)
			out.WriteString(discordEscapes.Replace(rest[:at[0]-before]) + parts[i][at[0]:at[1]])
			rest = parts[i][at[1]:]
		}
		parts[i] = out.String() + discordEscapes.Replace(rest)
	}
	return strings.Join(parts, "`")
}
