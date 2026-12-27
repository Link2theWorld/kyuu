package app

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/Link2theWorld/kyuu/internal/abuse"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/toolbridge"
)

// abuseTools prepare reports about attackers and list them. None of them sends: that takes a person who presses the button
// on the page. ready is called when letters wait.
func abuseTools(svc *abuseService, red *llm.Redactor, lang string, ready func()) []toolbridge.Tool {
	if red == nil {
		red = llm.NewRedactor()
	}
	text := func(what string) map[string]any { return map[string]any{"type": "string", "description": what} }
	mailbox := func(out map[string]any) map[string]any {
		out["mailbox_ready"], out["page"] = len(svc.State().Missing) == 0, abusePage[chatLanguage(lang)]
		return out
	}
	return []toolbridge.Tool{{
		Name: "prepare_reports", Act: core.ActCheck,
		Description: "Reads the logs and records of a period or of one event, and writes a letter to the network of each attacker. The letters wait for the person; nothing is sent. " +
			"Without arguments it takes the last 7 days. For the person it is now " + svc.g.nowUTC().Local().Format(time.RFC3339) + ".",
		Schema: map[string]any{"type": "object", "properties": map[string]any{
			"from":  text("start of the period, RFC 3339 with the offset of the person"),
			"to":    text("end of the period, likewise"),
			"event": text("the id of one intrusion, in place of a period"),
		}},
		Run: func(ctx context.Context, args map[string]any) (any, error) {
			prepared, err := svc.prepareNow(ctx, dashboard.AbusePrepareRequest{From: toolWord(args, "from"), To: toolWord(args, "to"), Event: toolWord(args, "event")})
			var partial *PartialAuditError
			if err != nil && !errors.As(err, &partial) {
				return nil, err
			}
			if len(prepared.Reports) > 0 && ready != nil {
				ready()
			}
			return mailbox(redactAbusePrepared(prepared, red)), nil
		},
	}, {
		Name: "list_reports", Act: core.ActLook,
		Description: "Lists the reports that wait for the person and those that left, newest first.",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		Run: func(ctx context.Context, _ map[string]any) (any, error) {
			reports, err := svc.store.ListAbuseReports(ctx)
			if err != nil {
				return nil, err
			}
			out := make([]toolAbuseReport, 0, min(len(reports), maxListedActions))
			for _, r := range reports[:min(len(reports), maxListedActions)] {
				out = append(out, redactAbuseReport(r, red))
			}
			return mailbox(map[string]any{"reports": out}), nil
		},
	}}
}

// abusePage is what the page with the letters is called in the language of the person.
var abusePage = map[string]string{"Simplified Chinese": "防护", "Korean": "보호", "Japanese": "防御", "English": "Protection"}

var leftOutWords = map[string]string{
	abuse.WhyOwn:      "an address of the person",
	abuse.WhyProxy:    "a proxy in front of the site, not the attacker",
	abuse.WhySignedIn: "somebody logged in from there, look first who that was",
	abuse.WhyReported: "reported recently",
	abuse.WhyNobody:   "the address registry names no mailbox for reports",
	abuse.WhyNoAnswer: "the address registry did not answer, try later",
	abuse.WhyTooMany:  "over the limit for one time",
}

type toolAbuseReport struct {
	ID        int64    `json:"id"`
	Status    string   `json:"status"`
	Network   string   `json:"network"`
	Form      bool     `json:"form,omitempty"`
	Addresses []string `json:"addresses"`
	Attacks   []string `json:"attacks"`
	Lines     int      `json:"lines"`
	First     string   `json:"first,omitempty"`
	Last      string   `json:"last,omitempty"`
	SentAt    string   `json:"sent_at,omitempty"`
}

type toolAbuseLeftOut struct {
	Address string `json:"address"`
	Count   int    `json:"count"`
	Why     string `json:"why"`
}

func redactAbusePrepared(p *AbusePrepared, r *llm.Redactor) map[string]any {
	reports := make([]toolAbuseReport, 0, len(p.Reports))
	for _, rep := range p.Reports {
		reports = append(reports, redactAbuseReport(rep, r))
	}
	left := make([]toolAbuseLeftOut, 0, len(p.LeftOut))
	for _, l := range p.LeftOut {
		left = append(left, toolAbuseLeftOut{
			Address: redactAbuseAddr(r, l.Address),
			Count:   l.Count,
			Why:     firstNonEmpty(leftOutWords[l.Why], l.Why),
		})
	}
	res := map[string]any{
		"reports":  reports,
		"left_out": left,
		"note":     "Letters wait for the person on the page. Nothing was sent.",
	}
	if !p.LogFrom.IsZero() {
		res["log_from"] = p.LogFrom.UTC().Format(time.RFC3339)
	}
	if len(p.FailedSources) > 0 {
		res["unread_sources"] = len(p.FailedSources)
	}
	return res
}

func redactAbuseReport(rep core.AbuseReport, r *llm.Redactor) toolAbuseReport {
	out := toolAbuseReport{
		ID:        rep.ID,
		Status:    string(rep.Status),
		Network:   r.RedactText(rep.Network),
		Form:      rep.Form != "",
		Addresses: make([]string, 0, len(rep.Sources)),
		Attacks:   []string{},
	}
	var first, last time.Time
	seenAttack := make(map[string]bool)
	for _, s := range rep.Sources {
		out.Addresses = append(out.Addresses, redactAbuseAddr(r, s.Address))
		out.Lines += s.Count
		if first.IsZero() || (!s.First.IsZero() && s.First.Before(first)) {
			first = s.First
		}
		if s.Last.After(last) {
			last = s.Last
		}
		for _, a := range s.Attacks {
			if !seenAttack[a] {
				seenAttack[a] = true
				out.Attacks = append(out.Attacks, a)
			}
		}
	}
	if !first.IsZero() {
		out.First = first.UTC().Format(time.RFC3339)
	}
	if !last.IsZero() {
		out.Last = last.UTC().Format(time.RFC3339)
	}
	if !rep.SentAt.IsZero() {
		out.SentAt = rep.SentAt.UTC().Format(time.RFC3339)
	}
	return out
}

func redactAbuseAddr(r *llm.Redactor, raw string) string {
	if p, err := core.ParseAddrOrPrefix(raw); err == nil {
		ph := r.RedactIP(p.Addr().String())
		if p.IsSingleIP() {
			return ph
		}
		return ph + "/" + strconv.Itoa(p.Bits())
	}
	return r.RedactText(raw)
}
