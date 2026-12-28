package remediation

import (
	"fmt"
	"strconv"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// ForNotice returns what to do about something that the logs show. There is nothing to run on the server: the answer is
// with the people who look after the site, or in its own settings.
func ForNotice(rule string, evidence map[string]any) core.RemediationPlan {
	client, _ := evidence["client"].(string)
	missing, _ := evidence["missing_percent"].(int)
	var steps []core.PlanNote
	switch rule {
	case core.RuleLiveSecretServed:
		steps = append(steps, note("live_look_at_file", "file", fmt.Sprint(evidence["site"], evidence["file"])))
		if named, _ := evidence["with_name"].(bool); named {
			steps = append(steps, note("live_named_client"))
		}
		steps = append(steps, note("live_hide_file"), note("live_replace_all"))
	case core.RuleLiveGatewayChange:
		if client != "" {
			steps = append(steps, note("live_own_change", "client", client))
		} else {
			steps = append(steps, note("live_who_changed"))
		}
		steps = append(steps, note("live_undo_change"))
	case core.RuleLiveSignedIn:
		steps = append(steps, note("live_was_it_you"))
		if account, _ := evidence["signed_in_as"].(string); account != "" {
			steps = append(steps, note("live_end_sessions", "account", account), note("live_left_behind"))
		} else {
			steps = append(steps, note("live_sign_out"))
		}
	case core.RuleLiveOwnServer:
		server, _ := evidence["own_server"].(string)
		if evidence["ssh"] == true {
			steps = append(steps, note("live_not_blocked", "server", server), note("live_own_program"), note("live_who_is_there", "server", server))
			break
		}
		steps = append(steps, note("live_not_blocked", "server", server), note("live_who_is_there", "server", server), note("live_passes_on", "server", server))
	case core.RuleLiveBehindProxy:
		switch evidence["through"] {
		case "hidden":
			steps = append(steps, note("live_proxy_not_blocked"), note("live_log_visitors"))
		case "cloudflare":
			steps = append(steps, note("live_past_firewall"), note("live_rule_at_cloudflare"))
		default:
			steps = append(steps, note("live_past_firewall"), note("live_rule_of_site"))
		}
	case core.RuleLiveSignUps:
		steps = append(steps, note("live_shared_address"), note("live_stop_sign_ups"))
	case core.RuleLiveRefused:
		steps = append(steps, note("live_own_program"), note("live_guessing"))
	case core.RuleLiveCrowdClaims:
		steps = append(steps, note("live_new_accounts"), note("live_stop_claims"))
	case core.RuleLiveCrowdSignIns:
		steps = append(steps, note("live_two_steps"), note("live_sign_ins"))
	case core.RuleLiveTrafficSurge:
		switch {
		case client != "":
			steps = append(steps, note("live_one_client", "client", client, "n", fmt.Sprint(evidence["client_percent"])))
		case missing >= 50:
			steps = append(steps, note("live_missing_pages", "n", strconv.Itoa(missing)), note("live_protection"))
		default:
			steps = append(steps, note("live_more_visitors"), note("live_protection"))
		}
	}
	switch evidence["page_rule"] {
	case "asked":
		steps = append(steps, note("live_page_asked"))
	case "include":
		steps = append(steps, note("live_page_include"))
	case "own_limit":
		steps = append(steps, note("live_page_own_limit"))
	}
	return core.RemediationPlan{Before: steps}
}
