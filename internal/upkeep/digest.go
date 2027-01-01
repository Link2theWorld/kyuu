package upkeep

import (
	"os"
	"runtime"
	"strings"
	"time"
)

const (
	DigestWaits = 12 * time.Hour // a summary that is older than that comes with the next one
	DigestApart = 4 * time.Hour  // so a trip to another time zone, or another hour, makes no second one
)

// DigestSlot returns the time that a summary is due for at now, and whether it is: nobody made it since, at the time last,
// and it is not too old. hours are those of the clock in loc, and on is when somebody turned the summaries on. next is
// the time of the one after that.
func DigestSlot(now, on, last time.Time, hours []int, loc *time.Location) (slot time.Time, due bool, next time.Time) {
	if len(hours) == 0 {
		return time.Time{}, false, time.Time{}
	}
	for _, t := range []*time.Time{&on, &last} {
		if t.After(now) { // the clock was ahead
			*t = time.Time{}
		}
	}
	here := now.In(loc)
	free := func(t time.Time) bool { return !t.Before(on) && (last.IsZero() || !t.Before(last.Add(DigestApart))) }
	var all []time.Time
	for day := -1; day <= 2; day++ {
		for _, h := range hours {
			all = append(all, time.Date(here.Year(), here.Month(), here.Day()+day, h, 0, 0, 0, loc))
		}
	}
	for _, t := range all {
		if !t.After(now) && t.After(slot) {
			slot = t
		}
	}
	due = now.Sub(slot) < DigestWaits && free(slot)
	if due {
		last = now
	}
	for _, t := range all {
		if t.After(now) && free(t) && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	return slot, due, next
}

// LocalZone is the time zone of the computer now. time.Local stays what it was when KYUU began.
func LocalZone() *time.Location {
	if _, set := os.LookupEnv("TZ"); set || runtime.GOOS == "windows" {
		return time.Local
	}
	return zoneOf("/etc/localtime")
}

func zoneOf(file string) *time.Location {
	raw, err := os.ReadFile(file)
	if err != nil {
		return time.Local
	}
	name := "Local"
	if to, err := os.Readlink(file); err == nil {
		if _, zone, ok := strings.Cut(to, "zoneinfo/"); ok {
			name = zone
		}
	}
	loc, err := time.LoadLocationFromTZData(name, raw)
	if err != nil {
		return time.Local
	}
	return loc
}
