package app

import (
	"slices"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

func TestChatsFollowIncidents(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	c, err := newDashboardChat(dashboardChatConfig{Global: GlobalOptions{Now: func() time.Time { return now }}})
	if err != nil {
		t.Fatal(err)
	}
	attack := func(id, incident string, steps ...bool) dashboard.HomeIntrusion {
		if steps == nil {
			steps = []bool{false, false, false, false}
		}
		return dashboard.HomeIntrusion{ID: id, Host: "web-" + id, IP: "192.0.2.1", Steps: steps, Incident: incident}
	}
	// Each sort is an hour after the one before.
	sort := func(attacks ...dashboard.HomeIntrusion) {
		t.Helper()
		now = now.Add(time.Hour)
		home := dashboard.HomeResponse{Intrusions: attacks}
		for _, x := range attacks { // newest first
			i := slices.IndexFunc(home.Incidents, func(in dashboard.HomeIncident) bool { return in.ID == x.Incident })
			if i < 0 {
				i = len(home.Incidents)
				home.Incidents = append(home.Incidents, dashboard.HomeIncident{ID: x.Incident, Why: []string{"decoy"}, Handled: true})
			}
			in := &home.Incidents[i]
			in.Intrusions, in.Hosts = append(in.Intrusions, x.ID), append(in.Hosts, x.Host)
			in.Handled = in.Handled && !slices.Contains(x.Steps, false)
		}
		c.sort(home)
	}
	check := func(what string, want ...string) {
		t.Helper()
		var got []string
		for _, ch := range c.state.Chats {
			row := ch.Topic
			if ch.Archived {
				row += " archived"
			}
			for _, m := range ch.Messages {
				row += " " + m.Text.Key
			}
			got = append(got, row)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%s:\n got %q\nwant %q", what, got, want)
		}
	}
	done := []bool{true, true, true, true}

	sort(attack("b", "b"), attack("a", "a"))
	check("two attacks that nothing connects", "incident:b iFirst", "incident:a iFirst")
	sort(attack("c", "a"), attack("b", "b"), attack("a", "a"))
	check("one more by the first", "incident:a iFirst iJoined", "incident:b iFirst")
	sort(attack("d", "a"), attack("c", "a"), attack("b", "a"), attack("a", "a"))
	check("a clue connects them all", "incident:a iFirst iJoined iJoinedMany", "incident:b archived iFirst iMerged")
	sort(attack("d", "a"), attack("c", "a"), attack("b", "b"), attack("a", "a"))
	check("a person takes one out", "incident:b iFirst iMerged iFirst", "incident:a iFirst iJoined iJoinedMany")
	sort(attack("d", "a", done...), attack("c", "a", done...), attack("b", "b", done...), attack("a", "a", done...))
	check("all dealt with", "incident:b archived iFirst iMerged iFirst", "incident:a archived iFirst iJoined iJoinedMany")
	sort(attack("a", "a"), attack("d", "a", done...), attack("c", "a", done...))
	check("they come back", "incident:a iFirst iJoined iJoinedMany iAgain", "incident:b archived iFirst iMerged iFirst")
	own := attack("e", "e")
	own.SeenOn, own.FromServer = "db", "paris"
	sort(own)
	if text := c.state.Chats[0].Messages[0].Text; text.Key != "iFirstOwn" || text.Vars["from"] != "paris" || text.Vars["on"] != "db" || text.Vars["ip"] != "" {
		t.Errorf("the address of a server of the owner: %+v", text)
	}
}
