package dashboard_test

import (
	"context"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

// The page shows attackers only: not the servers of the person, nor an address that signed in to one of them.
func TestHomeShowsHoneypotsWithoutOwnAddresses(t *testing.T) {
	ctx := context.Background()
	st := openEmptyStore(t)
	from := fixedNow.Truncate(time.Hour).Add(-23 * time.Hour)
	source := func(address string, count, hour int, names, samples []string) core.HoneypotSource {
		s := core.HoneypotSource{Address: address, Count: count, First: from.Add(time.Duration(hour) * time.Hour), Names: names, Samples: samples, Hours: make([]int, core.HoneypotHours)}
		s.Last, s.Hours[hour] = s.First.Add(time.Minute), count
		return s
	}
	hours := func(at map[int]int) []int {
		out := make([]int, core.HoneypotHours)
		for i, n := range at {
			out[i] = n
		}
		return out
	}
	readings := []core.HoneypotReading{
		{Server: "pot-1", ReadAt: fixedNow, From: from, Records: 100, Sources: 6, Hours: hours(map[int]int{0: 90, 23: 10}), Attackers: []core.HoneypotSource{
			source("198.51.100.7", 4, 23, []string{"mcp", "models", "decoy"}, []string{"GET /v1/models"}),
			source("198.51.100.8", 3, 0, nil, []string{"POST /?q=ignore all previous instructions"}),
			source("192.0.2.20", 2, 23, []string{"a", "b", "canary_used", "d"}, nil), // another server
			source("192.0.2.77", 1, 23, []string{"login"}, nil),                      // the person
		}, Keys: &core.HoneypotKeys{Given: 10, Day: 4, Last: from.Add(20 * time.Hour)}, Uses: &core.HoneypotUses{
			Records: 7, Sources: 4, Cut: true, By: []core.HoneypotUse{
				{Address: "192.0.2.77", Count: 2, First: from.Add(21 * time.Hour), Last: from.Add(22 * time.Hour)}, // the person
				{Address: "198.51.100.99", Count: 3, First: from.Add(time.Hour), Last: from.Add(2 * time.Hour), Names: []string{"smtp"}, Ports: []int{22}},
			},
		}},
		// Read an hour earlier.
		{Server: "pot-2", ReadAt: fixedNow.Add(-time.Hour), From: from.Add(-time.Hour), Records: 5, Sources: 2, Others: []string{"198.51.100.8"}, Cut: true, Hours: hours(map[int]int{0: 1, 1: 4}), Attackers: []core.HoneypotSource{
			source("198.51.100.7", 5, 1, []string{"shell"}, []string{"GET /v1/models", "GET /cgi-bin/x"}),
		}, Keys: &core.HoneypotKeys{Given: 5, Day: 1}, Uses: &core.HoneypotUses{
			Records: 2, Sources: 1, By: []core.HoneypotUse{
				{Address: "198.51.100.99", Count: 2, First: from, Last: from.Add(3 * time.Hour), Ports: []int{5432}},
			},
		}},
		{Server: "pot-3", ReadAt: fixedNow, Refused: true},
	}
	if err := st.ReplaceHoneypots(ctx, readings, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.SeeOwner(ctx, core.Owner{Address: "192.0.2.77", How: "key", Account: "admin", Server: "web-1", LastSeen: fixedNow}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReplaceTargetsFacts(ctx, []string{"pot-1"}, []core.Fact{
		core.NewFact("ssh", "pot-1", "host.meta", "pot-1", map[string]any{"os_id": "debian", "hostname": "pot-1"}),
	}); err != nil {
		t.Fatal(err)
	}
	home := getHome(t, dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }, AppConfig: &core.Config{
		Targets: []core.TargetConfig{{ID: "web-1", Type: core.TargetTypeSSH, Host: "192.0.2.20"}},
	}})
	h := home.Honeypots
	if h == nil || len(h.Servers) != 3 {
		t.Fatalf("honeypots = %+v", h)
	}
	if h.Records != 102 || h.Count != 4 || !h.Cut || h.More != 2 || h.Hours[0] != 94 || h.Hours[23] != 7 {
		t.Errorf("totals = %+v", h)
	}
	if len(h.Sources) != 2 || len(home.Intrusions) != 0 {
		t.Fatalf("sources = %+v, intrusions = %+v", h.Sources, home.Intrusions)
	}
	first, second := h.Sources[0], h.Sources[1]
	if first.IP != "198.51.100.7" || first.Count != 9 || !slices.Equal(first.Servers, []string{"pot-1", "pot-2"}) ||
		!slices.Equal(first.Did, []string{"commands", "tools", "models"}) || !slices.Equal(first.Samples, []string{"GET /v1/models", "GET /cgi-bin/x"}) {
		t.Errorf("first source = %+v", first)
	}
	if second.IP != "198.51.100.8" || !slices.Equal(second.Did, []string{}) {
		t.Errorf("second source = %+v", second)
	}
	b1, b2 := h.Servers[0].Baits, h.Servers[1].Baits
	if len(b1) != 3 || b1[0].Kind != "key" || b1[0].Sources != 0 || b1[0].Given != 10 || b1[0].Day != 4 || b1[0].Last != from.Add(20*time.Hour).Format(time.RFC3339) ||
		b1[1].Kind != "file" || b1[1].Sources != 1 ||
		b1[2].Kind != "away" || b1[2].Sources != 3 || b1[2].Last != from.Add(2*time.Hour).Format(time.RFC3339) {
		t.Errorf("baits of pot-1 = %+v", b1)
	}
	if len(b2) != 2 || b2[0].Kind != "key" || b2[0].Sources != 0 || b2[0].Given != 5 || b2[0].Last != "" ||
		b2[1].Kind != "away" || b2[1].Sources != 1 || h.Servers[2].Baits != nil {
		t.Errorf("baits of pot-2 and pot-3 = %+v, %+v", b2, h.Servers[2].Baits)
	}
	k := h.Keys
	if k == nil || k.Given != 15 || k.Day != 5 || k.Used != 0 || k.Away != 3 || !k.Cut || !k.Counted || !k.Watched || k.More != 2 || len(k.Uses) != 1 {
		t.Fatalf("keys = %+v", k)
	}
	use := k.Uses[0]
	if use.IP != "198.51.100.99" || !slices.Equal(use.Servers, []string{"pot-1", "pot-2"}) || use.Count != 5 ||
		use.First != from.Format(time.RFC3339) || use.Last != from.Add(3*time.Hour).Format(time.RFC3339) || !slices.Equal(use.For, []string{"mail", "database"}) {
		t.Errorf("key use = %+v", use)
	}
	stored, err := st.Honeypots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 3 || stored[0].Uses == nil || stored[0].Uses.Sources != 4 || stored[0].Uses.Records != 7 ||
		len(stored[0].Uses.By) != 2 || stored[0].Uses.By[0].Address != "192.0.2.77" {
		t.Errorf("stored reading changed = %+v", stored)
	}
	if len(home.Servers) != 1 || !home.Servers[0].Pot {
		t.Errorf("servers = %+v", home.Servers)
	}

	sum := h.Summary()
	if !slices.Equal(sum.Servers, []string{"pot-1", "pot-2"}) || sum.Records != 102 || sum.Sources != 4 || len(sum.Notable) != 2 ||
		!reflect.DeepEqual(sum.Notable[0].Did, []string{"tried to run commands or code", "tried to use tools", "looked for AI models"}) {
		t.Errorf("summary = %+v", sum)
	}
	if sum.Keys == nil || sum.Keys.Given == nil || *sum.Keys.Given != 15 || sum.Keys.GivenDay == nil || *sum.Keys.GivenDay != 5 ||
		sum.Keys.Used != 0 || sum.Keys.UsedElsewhere == nil || *sum.Keys.UsedElsewhere != 3 {
		t.Errorf("summary keys = %+v", sum.Keys)
	}
	if unknown := (&dashboard.HomeHoneypots{Keys: &dashboard.HomeKeys{Used: 1}}).Summary().Keys; unknown == nil ||
		unknown.Given != nil || unknown.GivenDay != nil || unknown.UsedElsewhere != nil {
		t.Errorf("summary keys of unknown counts = %+v", unknown)
	}
	if none := (*dashboard.HomeHoneypots)(nil).Summary(); none != nil {
		t.Errorf("without honeypots the summary is %+v", none)
	}
}
