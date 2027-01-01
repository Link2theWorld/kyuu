package core

import (
	"errors"
	"testing"
)

// A comparison that the owner did not turn on is no gap. One that is on and did not work is.
func TestOnlyAComparisonThatIsOnCanBeMissing(t *testing.T) {
	on, off := true, false
	cov := Coverage{
		FailedSources: []SourceFailure{NewSourceFailure(SourceKindIntel, "osv", "", errors.New("timeout"))},
		Unread: []UnreadPart{
			{"web", AdvisoriesPart + ": not compared with those for Debian 12 yet, run kyuu intel sync --inventory"},
			{"web", "firewall: needs root (nft list ruleset)"},
			{"old", AdvisoriesPart + ": none for Debian 10 since 2024-06"},
		},
	}
	for name, tc := range map[string]struct {
		choice         *bool
		unread, failed int
	}{"never asked": {nil, 2, 1}, "off": {&off, 2, 0}, "on": {&on, 3, 1}} {
		got := cov.Chosen(UpkeepConfig{CompareAdvisories: tc.choice})
		if len(got.Unread) != tc.unread || len(got.FailedSources) != tc.failed {
			t.Errorf("%s: unread %v, failed %v", name, got.Unread, got.FailedSources)
		}
	}
	if len(cov.Unread) != 3 || len(cov.FailedSources) != 1 {
		t.Error("the stored coverage changed")
	}
}
