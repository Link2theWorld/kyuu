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
	maxDigestFilled = 1500 // with the values, which an AI can repeat
	maxDigestAsk    = 5    // alerts that an AI hears of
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
		if a.Upgrade {
			do = l.Say("da:upgrade", nil)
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

// What an AI must not say by itself: a number in digits or words, that things are safe, and an address. A text that says it in
// another way than these still stands above the lines of KYUU.
var (
	digestCounts = regexp.MustCompile(`(?i)[一二两三四五六七八九十百千万几数多俩双半〇零]+\s*(?:余|多|来|个)?\s*(?:台|条|个|次|件|处|位|份|项|起|天|小时|分钟|家|名|组|批|周|月|年)` +
		`|一半|半数|大多|多数|大部分|(?:所有|全部|每|各)(?:的|一)?\s*(?:台|服务器|主机|机器|告警|入侵)` +
		`|\b(?:zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|(?:thir|four|fif|six|seven|eigh|nine)teen|(?:twen|thir|for|fif|six|seven|eigh|nine)ty|dozens?|hundreds?|thousands?|both|twice|several|couple|half|none|a (?:single|pair|few|handful)|most of)\b` +
		`|\b(?:all|every|each)(?: of)?(?: (?:the|your|other))?(?: \w+)? (?:servers?|hosts?|machines?|alerts?|intrusions?)\b` +
		`|하나|둘|셋|넷|절반|대부분|(?:한|두|세|네|다섯|여섯|일곱|여덟|아홉|열|몇|여러|수십|수백)\s*(?:대|개|건|번|곳|명|시간|일)|모든\s*(?:서버|경고|침입)` +
		`|(?:ひと|ふた|みっ|よっ|いつ|むっ|なな|やっ|ここの)つ|[一二三四五六七八九十百千数複半全]+\s*(?:台|件|個|回|か所|箇所|人|日|時間|数)|(?:すべて|全て|全部|ほとんど)の?\s*(?:サーバー|アラート|侵入)`)
	digestSafe = regexp.MustCompile(`(?i)安全|正常|放心|平安|安心|稳定|良好|顺利|健康|没事|无事|如常|无恙|没有?(?:任何|什么|其他|其它|别的|新的?|再)*\s*(?:问题|发现|入侵|风险|威胁|攻击|漏洞|异常|告警|危险|影响)|沒問題` +
		`|无(?:任何|其他|新)*(?:异常|风险|威胁|问题|入侵|攻击|影响)|(?:不用|不必|无需|无须|别|不需要?)(?:太|再|过于)?(?:担心|担忧|处理|理会|管)` +
		`|\b(?:safe(?:ly)?|secured?|clear|fine|good|ok|okay|normal(?:ly)?|healthy|stable|harmless|unaffected|intact|protected|nothing|under control|worry|worries|worried)\b` +
		`|\b(?:no|without|free of|not (?:find|found|see|seen|detect|detected))(?: \w+){0,2} (?:problems?|issues?|threats?|attacks?|intrusions?|alerts?|risks?|danger|concerns?|signs?|evidence|flaws?|vulnerabilit(?:y|ies)|need)\b` +
		`|안전|안심|정상|괜찮|걱정|양호|안정|이상무|(?:문제|이상|침입|위험|위협|공격|경고|영향)\s*(?:점)?\s*(?:가|이|는|은|도)?\s*(?:더\s*)?(?:없|발견되지|보이지)` +
		`|問題(?:は|が)?(?:な|あり)|異常(?:は|が)?(?:な|あり)|大丈夫|心配|無事|順調|安定|健全|良好|(?:問題|異常|侵入|脅威|危険|リスク|攻撃|アラート|影響)(?:は|が|も)?(?:な[いくし]|ありません|見つか(?:りません|らな|っていません)|見られ(?:ません|な))`)
	digestLink = regexp.MustCompile("(?i)://|www\\.|@|[\\p{L}\\p{N}-]+\\.\\p{L}{2,}|[`<>*#|\\[\\]]")
)

// digestTerm is the name of a thing with a number in it, which KYUU gives to the AI itself.
var digestTerm = regexp.MustCompile(`(?i)\btwo-(?:step|factor)\b|2\s?(?:단계|段階)`)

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
	plain = digestTerm.ReplaceAllString(plain, "")
	joined := digestMark.ReplaceAllString(text, "x") // a mark can be a part of an address
	if unknown || strings.ContainsAny(plain, "{}") || strings.ContainsFunc(plain, unicode.IsNumber) ||
		digestCounts.MatchString(plain) || digestSafe.MatchString(plain) || digestLink.MatchString(joined) {
		return "", errDigestText
	}
	for _, name := range needed {
		if !slices.Contains(used, name) {
			return "", errDigestText
		}
	}
	if text = digestMark.ReplaceAllStringFunc(text, func(m string) string { return values[m[1:len(m)-1]] }); utf8.RuneCountInString(text) > maxDigestFilled {
		return "", errDigestText
	}
	return text, nil
}
