package core

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// PageRule is a website rule about one page and everybody who asks for it, while many networks attack it together.
type PageRule struct {
	Page    string `json:"page"`           // method and path
	Site    string `json:"site,omitempty"` // empty for all websites that the engine serves
	Engine  string `json:"engine"`         // cloudflare, nginx or caddy
	Minutes int    `json:"minutes"`        // how long it lasts
	// Limit is how many requests a minute pass, and OneIn that one of so many does while the attack goes on as it was seen.
	Limit int `json:"limit,omitempty"`
	OneIn int `json:"one_in,omitempty"`
	// Usual and Seen are the requests in the busiest minute before the attack and in it.
	Usual int `json:"usual,omitempty"`
	Seen  int `json:"seen,omitempty"`
}

// ToDecoy reports whether the action sends its source to the decoy site, see LocalWAFConfig.Decoy.
func (r EnforcementRecord) ToDecoy() bool {
	return r.Kind == "waf_rule" && r.Receipts["waf.action"] == "decoy"
}

// PageRule returns what the action does to a page, or nil for any other action.
func (r EnforcementRecord) PageRule() *PageRule {
	var rule struct {
		Backend   string        `json:"backend"`
		TTL       time.Duration `json:"ttl"`
		Predicate struct {
			Methods   []string `json:"methods"`
			Hostnames []string `json:"hostnames"`
			Crowd     *struct {
				PageRule
				Path string `json:"path"`
			} `json:"crowd"`
		} `json:"predicate"`
	}
	if r.Kind != "waf_rule" || json.Unmarshal([]byte(r.Candidate), &rule) != nil || rule.Predicate.Crowd == nil {
		return nil
	}
	p := rule.Predicate.Crowd.PageRule
	p.Page = strings.Join(append(rule.Predicate.Methods, rule.Predicate.Crowd.Path), " ")
	p.Site = strings.Join(rule.Predicate.Hostnames, ", ")
	p.Engine, p.Minutes = strings.TrimPrefix(rule.Backend, "local_"), int(rule.TTL.Minutes())
	return &p
}

// Cost says what the rule does to visitors.
func (p PageRule) Cost() []string {
	page := p.Page
	if p.Site != "" {
		page += " on " + p.Site
	}
	var out []string
	switch p.Engine {
	case "cloudflare":
		out = append(out, fmt.Sprintf("Everybody who asks for %s has to pass a check of Cloudflare first. Apps, programs and requests that a page sends in the background do not pass it.", page))
	case "caddy":
		out = append(out, fmt.Sprintf("Caddy lets 1 of %d requests for %s pass, whoever sends them, and turns the others away. It does so until the rule ends, also when the attack is over before.", p.OneIn, page))
	default:
		out = append(out, fmt.Sprintf("nginx lets %d requests a minute for %s pass, of visitors and attackers together, and turns the others away. At the rate of the attack that is about 1 of %d.", p.Limit, page, p.OneIn))
	}
	if p.Seen > 0 {
		out = append(out, fmt.Sprintf("The log has at most %d of them a minute before the attack, and %d in it.", p.Usual, p.Seen))
	}
	return append(out, fmt.Sprintf("The rule ends by itself after %d minutes.", p.Minutes))
}
