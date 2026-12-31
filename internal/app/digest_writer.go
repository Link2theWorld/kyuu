package app

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

const (
	maxDigestText   = 600
	maxDigestAsk    = 5 // alerts that an AI hears of
	digestMaxTokens = 300
)

// digestWriteTimeout is how long KYUU waits for the AI. The lines go out without its text.
var digestWriteTimeout = time.Minute

// digestPrompt returns all that an AI gets about f, what its marks stand for, and nil without news. It has numbers, and what
// KYUU itself says about a kind of alert. What came from a server, a name or a title, has only a mark.
func digestPrompt(f dashboard.DigestFacts, l wording.Lang) (ask *dashboard.DigestAsk, values map[string]string) {
	if !f.News() || f.Stale {
		return nil, nil
	}
	ask, values = &dashboard.DigestAsk{Must: []string{}, Facts: map[string]dashboard.DigestAskFact{}, Alerts: []dashboard.DigestAskAlert{}}, map[string]string{}
	for _, x := range []struct {
		mark string
		n    int
		must bool
	}{
		{"intrusions", f.Unhandled(), true}, {"new_now", f.NewNow, true}, {"missed", len(f.Missed), true},
		{"new_soon", f.NewSoon, false}, {"new_later", f.NewLater, false}, {"handled", len(f.Intrusions) - f.Unhandled(), false},
		{"fixed", f.Fixed, false}, {"blocked", f.Blocked, false}, {"open", f.Open, false},
	} {
		if x.n == 0 {
			continue
		}
		values[x.mark] = l.Say("da:"+x.mark, wording.Vars{"n": x.n})
		ask.Facts[x.mark] = dashboard.DigestAskFact{N: x.n, Is: values[x.mark]}
		if x.must || len(ask.Must) == 0 { // a text about nothing would be a guess
			ask.Must = append(ask.Must, x.mark)
		}
	}
	marks := map[string]string{} // of the servers
	for _, a := range f.New {
		what, do := l.Alert(core.Finding{RuleID: a.Rule})
		if what == "" || len(ask.Alerts) == maxDigestAsk {
			continue
		}
		mark := "A" + strconv.Itoa(len(ask.Alerts)+1)
		alert := dashboard.DigestAskAlert{Mark: mark, What: oneSpace(what), Do: oneSpace(do)}
		for _, name := range a.Servers {
			if marks[name] == "" {
				marks[name] = "S" + strconv.Itoa(len(marks)+1)
				values[marks[name]] = oneSpace(name)
			}
			alert.On = append(alert.On, marks[name])
		}
		values[mark] = oneSpace(a.Title[l])
		ask.Alerts = append(ask.Alerts, alert)
	}
	return ask, values
}

func oneSpace(s string) string { return strings.Join(strings.Fields(s), " ") }

// writeDigest has the AI write the paragraph above the lines. by and tokens say what was asked, also when the text is of no
// use. Without an AI and without news all are empty.
func (u *upkeeper) writeDigest(ctx context.Context, f dashboard.DigestFacts, language string) (text, by string, tokens int, err error) {
	ask, values := digestPrompt(f, wording.Of(language))
	if ask == nil || u.digestAI == nil {
		return "", "", 0, nil
	}
	client, limits, err := u.digestAI()
	if err != nil || client == nil {
		return "", "", 0, err
	}
	data, err := llm.WrapUntrustedDataJSON(ask)
	if err != nil {
		return "", "", 0, err
	}
	system, by := llm.DigestSystemPrompt(language), client.Provider()
	ok, _, err := u.st.CheckTokenBudget(ctx, u.g.nowUTC(), llm.EstimateTokens(system)+llm.EstimateTokens(data)+digestMaxTokens, limits.DailyTokenBudget, limits.MonthlyTokenBudget)
	if err != nil {
		return "", by, 0, err
	} else if !ok {
		return "", by, 0, llm.ErrChatBudget
	}
	wait, cancel := context.WithTimeout(ctx, digestWriteTimeout)
	defer cancel()
	resp, err := client.Complete(wait, llm.CompletionRequest{SystemPrompt: system, UserPrompt: data, MaxTokens: digestMaxTokens, Level: llm.LevelRoute})
	if err != nil {
		return "", by, 0, err
	}
	tokens = resp.PromptTokens + resp.CompletionTokens
	_ = u.st.RecordTokenUsage(ctx, u.g.nowUTC(), by, firstNonEmpty(resp.Model, client.Model()), resp.PromptTokens, resp.CompletionTokens)
	if text, err = llm.DigestText(resp.Content); err == nil {
		text, err = fillDigest(text, values, ask.Must)
	}
	return text, by, tokens, err
}

// digestMark is a place where KYUU puts a number, the name of a server or the title of an alert.
var digestMark = regexp.MustCompile(`\{(\w+)\}`)

// What an AI must not say by itself: a number in digits or words, that things are safe, and an address.
var (
	digestCounts = regexp.MustCompile(`(?i)[一二两三四五六七八九十百千万几数]+\s*(?:台|条|个|次|件|处|位|份|项|起|天|小时|分钟)` +
		`|\b(?:one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|dozens?|hundreds?|thousands?|both|twice|several|couple)\b` +
		`|(?:한|두|세|네|다섯|여섯|일곱|여덟|아홉|열|몇)\s*(?:대|개|건|번|곳|명|시간|일)` +
		`|(?:ひと|ふた|みっ|よっ)つ|[一二三四五六七八九十百千数]+\s*(?:台|件|個|回|か所|箇所|人|日|時間)`)
	digestSafe = regexp.MustCompile(`(?i)安全|没有?问题|沒問題|正常|放心|平安|安心|\b(?:safe|secure|clear|fine|good|protected|no (?:problems?|issues?|threats?|attacks?))\b` +
		`|안전|안심|정상|문제\s*(?:가|는)?\s*없|이상\s*(?:이|은)?\s*없|問題(?:は|が)?(?:な|あり)|異常(?:は|が)?(?:な|あり)|大丈夫`)
	digestLink = regexp.MustCompile("(?i)://|www\\.|@|[a-z0-9-]+\\.[a-z]{2,}|[`<>*#|\\[\\]]")
)

var errDigestText = errors.New("app: the AI wrote something that KYUU does not send")

// fillDigest puts the values into what an AI wrote. It returns an error for a text that says more than the values do.
func fillDigest(text string, values map[string]string, needed []string) (string, error) {
	text = strings.Join(strings.Fields(text), " ")
	if text == "" || !utf8.ValidString(text) || utf8.RuneCountInString(text) > maxDigestText {
		return "", errDigestText
	}
	var used []string
	unknown := false
	plain := digestMark.ReplaceAllStringFunc(text, func(m string) string {
		name := m[1 : len(m)-1]
		if _, ok := values[name]; !ok {
			unknown = true
		}
		used = append(used, name)
		return " "
	})
	if unknown || strings.ContainsAny(plain, "{}") || strings.ContainsFunc(plain, unicode.IsNumber) ||
		digestCounts.MatchString(plain) || digestSafe.MatchString(plain) || digestLink.MatchString(plain) {
		return "", errDigestText
	}
	for _, name := range needed {
		if !slices.Contains(used, name) {
			return "", errDigestText
		}
	}
	return digestMark.ReplaceAllStringFunc(text, func(m string) string { return values[m[1:len(m)-1]] }), nil
}
