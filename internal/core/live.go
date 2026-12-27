package core

import "strings"

const liveRulePrefix = "live."

// Rules about what the logs show while KYUU runs. An audit can neither find such a problem nor tell that it is over.
const (
	RuleLiveSignUps       = liveRulePrefix + "sign_ups"       // one client registered account after account
	RuleLiveRefused       = liveRulePrefix + "refused"        // the site turned down the password or key of one client again and again
	RuleLiveCrowdClaims   = liveRulePrefix + "crowd_claims"   // many clients came once, to register or for what the site hands out
	RuleLiveCrowdSignIns  = liveRulePrefix + "crowd_sign_ins" // many clients tried a password or two each
	RuleLiveTrafficSurge  = liveRulePrefix + "traffic_surge"
	RuleLiveGatewayChange = liveRulePrefix + "gateway_change" // somebody changed an AI gateway as its administrator
	RuleLiveSecretServed  = liveRulePrefix + "secret_served"  // the site gave somebody a file with passwords or keys
	RuleLiveSignedIn      = liveRulePrefix + "signed_in"      // one client tried password after password, and then one worked
	RuleLiveOwnServer     = liveRulePrefix + "own_server"     // an attack on the site comes from a server of the user
	RuleLiveBehindProxy   = liveRulePrefix + "behind_proxy"   // an attack came through a proxy, where KYUU has nothing that stops it
)

// Live reports whether the finding comes from the logs and not from an audit.
func (f Finding) Live() bool { return strings.HasPrefix(f.RuleID, liveRulePrefix) }
