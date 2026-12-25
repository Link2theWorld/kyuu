package anomaly

import (
	"slices"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// deedSignals are the signals of what a source did, the worst first.
var deedSignals = []struct {
	deed    core.Deed
	signals []string
}{
	{core.DeedGotIn, []string{"auth_success_after_failures", signalSSHAuthSuccess, signalSSHLoginAfterWeb}},
	{core.DeedSecretsTaken, []string{"secret_files_taken"}},
	{core.DeedDecoy, []string{
		"decoy_console_data_read", "decoy_console_login", core.SignalDecoyInferenceUsed, "internal_canary_triggered", "decoy_credential_used",
		"external_decoy_value_used",
	}},
	{core.DeedExploit, []string{"exploit_payload_detected", "jwt_alg_none_probe", "oob_callback_in_request"}},
	{core.DeedTurns, []string{"distributed_replay", signalOneShotSources}},
	{core.DeedPasswords, []string{"auth_bruteforce_burst", "ssh_auth_bruteforce", signalSSHMultiAccount, "account_recovery_abuse"}},
	{core.DeedSecrets, []string{"credential_bridge_path_hunt"}},
}

// DeedOf says in words that everybody knows what a source did. It is empty when the event is not about a source, or when
// another program reported it without a signal that KYUU knows.
func DeedOf(category ThreatCategory, signals []string) core.Deed {
	if category == CategoryHostCompromise {
		return ""
	}
	for _, d := range deedSignals {
		if slices.ContainsFunc(d.signals, func(s string) bool { return slices.Contains(signals, s) }) {
			return d.deed
		}
	}
	switch category {
	case CategoryCanaryIntrusion:
		return core.DeedDecoy
	case CategoryExploitAttempt:
		return core.DeedExploit
	case CategoryDistributedReplay:
		return core.DeedTurns
	case CategoryAuthBruteForce:
		return core.DeedPasswords
	case CategoryArtexAgent, CategoryAIPentestAgent, CategoryAutomatedScanner:
		return core.DeedProbes
	}
	return ""
}
