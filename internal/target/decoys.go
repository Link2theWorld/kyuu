package target

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	lookDecoys = "decoys"
	// The script gives up earlier. This is for a server that no longer answers.
	decoysTimeout = 40 * time.Second
)

// ErrNoDecoyList reports a server whose owner named no logs of honeypots.
var ErrNoDecoyList = errors.New("target: the server has no list of honeypot logs")

// Decoys sums up the logs of the honeypots on a server. The script there knows them from the file /etc/kyuu/decoy-logs.
func (c *EphemeralSSHCollector) Decoys(ctx context.Context, t core.TargetConfig) (core.HoneypotReading, error) {
	ctx, cancel := context.WithTimeout(ctx, decoysTimeout)
	defer cancel()
	res, err := c.Look(ctx, t, LookRequest{Look: lookDecoys})
	if err != nil {
		return core.HoneypotReading{}, err
	}
	r, err := readDecoys(res)
	r.Server, r.ReadAt = t.ID, time.Now().UTC()
	if c.Now != nil {
		r.ReadAt = c.Now().UTC()
	}
	// The chart of all servers begins with the latest From, so one from the future would empty it.
	if limit := r.ReadAt.Add(-(core.HoneypotHours - 1) * time.Hour); r.From.After(limit) {
		r.From = limit.Truncate(time.Hour)
	}
	return r, err
}

func readDecoys(res LookResult) (core.HoneypotReading, error) {
	var r core.HoneypotReading
	keys := func() *core.HoneypotKeys {
		if r.Keys == nil {
			r.Keys = &core.HoneypotKeys{}
		}
		return r.Keys
	}
	uses := func() *core.HoneypotUses {
		if r.Uses == nil {
			r.Uses = &core.HoneypotUses{}
		}
		return r.Uses
	}
	for _, u := range res.Unread {
		switch {
		case u.Name == lookDecoys && u.Value == "no_list": // not the name of a log, which attackers can choose
			return r, ErrNoDecoyList
		case u.Name == lookDecoys && u.Value == "unsafe_list":
			r.Refused = true
		case u.Value == "link":
			r.Links = append(r.Links, u.Name)
		}
	}
	for _, v := range res.Values {
		switch v.Name {
		case "from":
			r.From = lookTime(v.Value)
		case "records":
			r.Records = lookCount(v.Value)
		case "sources":
			r.Sources = lookCount(v.Value)
		case "cut":
			r.Cut = v.Value != "0"
		case "hours":
			r.Hours = lookCounts(v.Value)
		case "others":
			for _, text := range strings.Fields(v.Value) {
				if addr, err := netip.ParseAddr(text); err == nil {
					r.Others = append(r.Others, addr.Unmap().String())
				}
			}
		case "keys_given":
			keys().Given = lookCount(v.Value)
		case "keys_day":
			keys().Day = lookCount(v.Value)
		case "keys_last":
			keys().Last = lookTime(v.Value)
		case "keys_cut":
			keys().Cut = v.Value != "0"
		case "uses_records":
			uses().Records = lookCount(v.Value)
		case "uses_sources":
			uses().Sources = lookCount(v.Value)
		case "uses_cut":
			uses().Cut = v.Value != "0"
		}
	}
	if r.Refused {
		return r, nil
	}
	if r.From.IsZero() || len(r.Hours) != core.HoneypotHours {
		return r, errors.New("target: the server printed no summary of its honeypots")
	}
	for _, t := range res.Tables {
		// The columns tell the tables apart: uses never become attackers, and attackers never become uses.
		switch {
		case slices.Contains(t.Columns, "address"):
			for _, row := range t.Rows {
				if src, ok := decoySource(t.Columns, row); ok {
					r.Attackers = append(r.Attackers, src)
				}
			}
		case r.Uses != nil && slices.Equal(t.Columns, []string{"user", "uses", "first", "last", "ports", "names"}):
			for _, row := range t.Rows {
				if use, ok := decoyUse(t.Columns, row); ok {
					r.Uses.By = append(r.Uses.By, use)
				}
			}
		}
	}
	return r, nil
}

func decoyUse(columns, row []string) (core.HoneypotUse, bool) {
	var u core.HoneypotUse
	for i, column := range columns {
		v := row[i]
		switch column {
		case "user":
			addr, err := netip.ParseAddr(v)
			if err != nil || addr.Unmap().IsLoopback() || addr.IsUnspecified() {
				return u, false
			}
			u.Address = addr.Unmap().String()
		case "uses":
			u.Count = lookCount(v)
		case "first":
			u.First = lookTime(v)
		case "last":
			u.Last = lookTime(v)
		case "ports":
			for _, p := range strings.Fields(v) {
				if n := lookCount(p); n > 0 && n < 65536 {
					u.Ports = append(u.Ports, n)
				}
			}
			slices.Sort(u.Ports)
		case "names":
			u.Names = strings.Fields(v)
		}
	}
	return u, u.Address != "" && u.Count > 0 && !u.First.IsZero() && !u.Last.IsZero()
}

func decoySource(columns, row []string) (core.HoneypotSource, bool) {
	var s core.HoneypotSource
	for i, column := range columns {
		v := row[i]
		switch column {
		case "address":
			addr, err := netip.ParseAddr(v)
			// The checks of the honeypot itself come from the loopback address.
			if err != nil || addr.Unmap().IsLoopback() || addr.IsUnspecified() {
				return s, false
			}
			s.Address = addr.Unmap().String()
		case "count":
			s.Count = lookCount(v)
		case "first":
			s.First = lookTime(v)
		case "last":
			s.Last = lookTime(v)
		case "ports":
			for _, p := range strings.Fields(v) {
				if n := lookCount(p); n > 0 && n < 65536 {
					s.Ports = append(s.Ports, n)
				}
			}
			slices.Sort(s.Ports)
		case "names":
			s.Names = strings.Fields(v)
		case "hours":
			s.Hours = lookCounts(v)
		case "sample":
			if v = strings.TrimSpace(v); v != "" {
				s.Samples = append(s.Samples, v)
			}
		}
	}
	return s, s.Address != "" && s.Count > 0 && len(s.Hours) == core.HoneypotHours && !s.First.IsZero() && !s.Last.IsZero()
}

// lookTime returns the zero time for what is no time, and for a year that JSON cannot hold.
func lookTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	if t = t.UTC(); t.Year() > 9999 || t.Year() < 1970 {
		return time.Time{}
	}
	return t
}

func lookCount(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func lookCounts(s string) []int {
	var out []int
	for _, part := range strings.Split(s, ",") {
		out = append(out, lookCount(part))
	}
	return out
}
