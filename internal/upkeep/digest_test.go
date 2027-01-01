package upkeep

import (
	"testing"
	"time"
)

// One summary for each hour of each day: also after a sleep, a trip and a night with a change of the clock.
func TestDigestSlot(t *testing.T) {
	la, _ := time.LoadLocation("America/Los_Angeles")
	tk, _ := time.LoadLocation("Asia/Tokyo")
	p := func(loc *time.Location, s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, loc)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	no := time.Time{}
	for _, c := range []struct {
		name          string
		now, on, last time.Time
		hours         []int
		loc           *time.Location
		due           bool
	}{
		{"before the hour", p(la, "2026-12-30 07:59"), no, p(la, "2026-12-29 08:00"), []int{8}, la, false},
		{"at the hour", p(la, "2026-12-30 08:00"), no, p(la, "2026-12-29 08:00"), []int{8}, la, true},
		{"done", p(la, "2026-12-30 08:01"), no, p(la, "2026-12-30 08:00"), []int{8}, la, false},
		{"woke at 11", p(la, "2026-12-30 11:00"), no, p(la, "2026-12-29 08:00"), []int{8}, la, true},
		{"woke at 20:01", p(la, "2026-12-30 20:01"), no, p(la, "2026-12-29 08:00"), []int{8}, la, false},
		{"evening, woke next morning 7:30", p(la, "2026-12-31 07:30"), no, p(la, "2026-12-29 20:00"), []int{20}, la, true},
		{"both, slept until 19", p(la, "2026-12-30 19:00"), no, p(la, "2026-12-29 20:00"), []int{8, 20}, la, true},
		{"both, 20 right after 19", p(la, "2026-12-30 20:00"), no, p(la, "2026-12-30 19:00"), []int{8, 20}, la, false},
		{"both, evening", p(la, "2026-12-30 20:00"), no, p(la, "2026-12-30 08:00"), []int{8, 20}, la, true},
		{"8 to 9 at 8:30", p(la, "2026-12-30 14:30"), no, p(la, "2026-12-30 08:00"), []int{9}, la, false},
		{"turned on at 10", p(la, "2026-12-30 10:00"), p(la, "2026-12-30 09:58"), no, []int{8}, la, false},
		{"turned on at 7", p(la, "2026-12-30 08:00"), p(la, "2026-12-30 07:00"), no, []int{8}, la, true},
		{"LA to Tokyo", p(tk, "2026-12-31 08:00"), no, p(la, "2026-12-30 08:00"), []int{8}, tk, true},
		{"Tokyo to LA same day", p(la, "2026-12-30 16:00"), no, p(tk, "2026-12-31 08:00"), []int{8}, la, false},
		{"Tokyo to LA next morning", p(la, "2026-12-31 08:00"), no, p(tk, "2026-12-31 08:00"), []int{8}, la, true},
		{"spring day 8", p(la, "2026-03-08 08:00"), no, p(la, "2026-03-07 08:00"), []int{8}, la, true},
		{"spring day 2, no such hour", p(la, "2026-03-08 03:00"), no, p(la, "2026-03-07 02:00"), []int{2}, la, true},
		{"autumn day 1, first", time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC), no, p(la, "2026-10-31 01:00"), []int{1}, la, true},
		{"autumn day 1, second", time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC), no, time.Date(2026, 11, 1, 8, 0, 5, 0, time.UTC), []int{1}, la, false},
		{"clock was ahead", p(la, "2026-12-30 08:00"), no, p(la, "2027-03-01 08:00"), []int{8}, la, true},
		{"clock was ahead when it was turned on", p(la, "2026-12-30 08:00"), p(la, "2027-03-01 07:00"), no, []int{8}, la, true},
	} {
		if slot, due, next := DigestSlot(c.now, c.on, c.last, c.hours, c.loc); due != c.due || !next.After(c.now) {
			t.Errorf("%s: due %v for %s, next %s", c.name, due, slot, next)
		}
	}
	for _, hours := range [][]int{{8}, {8, 20}, {5, 23}} {
		n, on, last := 0, p(la, "2026-01-01 00:00"), no
		for now := on.Add(37 * time.Second); now.Before(p(la, "2027-01-01 00:00")); now = now.Add(7 * time.Minute) {
			if _, due, _ := DigestSlot(now, on, last, hours, la); due {
				n++
				last = now
			}
		}
		if n != 365*len(hours) {
			t.Errorf("%d summaries at %v in 2026", n, hours)
		}
	}
}
