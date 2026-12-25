package core

import (
	"maps"
	"slices"
)

// AskReason says why a person decides about an action, even where KYUU may act by itself. It is empty where it does not.
type AskReason string

const (
	// About the source of an attack.
	AskOwnerAddress    AskReason = "owner_address"
	AskVisitorsAddress AskReason = "visitors_address"
	AskMaybeOwner      AskReason = "maybe_owner"
	AskManyPeople      AskReason = "many_people"
	AskKnownAccount    AskReason = "known_account"
	AskOutsideDecoy    AskReason = "outside_decoy"
	AskUnsureSource    AskReason = "unsure_source"
	AskUnsureServer    AskReason = "unsure_server"
	AskUnconfirmed     AskReason = "unconfirmed"
	AskNetworkRange    AskReason = "network_range"
	AskSharedRange     AskReason = "shared_range"
	AskAllVisitors     AskReason = "all_visitors"

	// About what the audit found.
	AskBelowHigh     AskReason = "evidence_below_high"
	AskBelowCritical AskReason = "below_critical"
	AskAuthUnknown   AskReason = "auth_unknown"
	AskNonCoreHost   AskReason = "non_core_host"
	AskIrreversible  AskReason = "irreversible"
	AskUnknownKind   AskReason = "unknown_kind"

	// About what happened before, the server and the configuration.
	AskUndoneBefore AskReason = "undone_before"
	AskWorseBefore  AskReason = "worse_before"
	AskLoginsUnread AskReason = "logins_unread"
	AskNoExpiry     AskReason = "no_expiry"
	AskByRule       AskReason = "rule_ask"
)

// The console has the same in blocking.js.
var askReasons = map[AskReason]string{
	AskOwnerAddress:    "your own address",
	AskVisitorsAddress: "an address that many visitors share",
	AskMaybeOwner:      "perhaps somebody who runs the server",
	AskManyPeople:      "several people signed in from this address",
	AskKnownAccount:    "perhaps somebody with an account on the server",
	AskOutsideDecoy:    "only decoys that anybody can find were touched",
	AskUnsureSource:    "the address in the log may be made up",
	AskUnsureServer:    "the log does not say which server it is about",
	AskUnconfirmed:     "the source address is not verified",
	AskNetworkRange:    "a whole range of addresses",
	AskSharedRange:     "a kind of address that many people share",
	AskAllVisitors:     "the rule is about every visitor",
	AskBelowHigh:       "the risk is not high",
	AskBelowCritical:   "the signs are not clear enough",
	AskAuthUnknown:     "the service may have a login of its own",
	AskNonCoreHost:     "the server is not marked as important",
	AskIrreversible:    "it cannot be undone",
	AskUnknownKind:     "KYUU does not know this kind of action",
	AskUndoneBefore:    "the last block was undone",
	AskWorseBefore:     "after the last block the server or a site did not answer",
	AskLoginsUnread:    "KYUU could not read who signs in to the server",
	AskNoExpiry:        "the firewall of this machine cannot lift it by itself",
	AskByRule:          "a rule in kyuu.yaml asks for it",
}

// AskReasons lists them all.
func AskReasons() []AskReason { return slices.Sorted(maps.Keys(askReasons)) }

func (r AskReason) String() string { return askReasons[r] }
