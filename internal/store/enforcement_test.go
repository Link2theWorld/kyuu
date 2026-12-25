package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestEnforcementRecordsStore(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "kyuu.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	base := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	mk := func(id, key string, status core.EnforcementStatus, created time.Time) core.EnforcementRecord {
		exp := created.Add(24 * time.Hour)
		return core.EnforcementRecord{
			ID: id, Key: key, Kind: "block_source", TargetID: "web-1", Subject: "203.0.113.7", Status: status,
			Verdict: "execute", Reason: "decoy_used", CreatedAt: created, UpdatedAt: created, ExpiresAt: &exp,
			Receipts: map[string]string{"host.rules": "4"},
		}
	}
	recs := []core.EnforcementRecord{
		mk("enf_aaaa00000001", "block_source|web-1|203.0.113.7", core.EnforcementExpired, base),
		mk("enf_aaaa00000002", "block_source|web-1|203.0.113.7", core.EnforcementActive, base.Add(time.Second)),
		mk("enf_bbbb00000003", "restrict_service_port|web-1|11434", core.EnforcementPending, base.Add(1500*time.Millisecond)),
		mk("enf_cccc00000004", "block_oob_egress|web-1|interactsh", core.EnforcementActive, base.Add(2*time.Second)),
	}
	for _, r := range recs {
		if err := st.PutEnforcementRecord(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.PutEnforcementRecord(ctx, core.EnforcementRecord{ID: "enf_dddd00000005"}); err == nil {
		t.Fatal("record without key accepted")
	}

	got, err := st.GetEnforcementRecord(ctx, "enf_aaaa00000002")
	if err != nil || got.Status != core.EnforcementActive || got.Receipts["host.rules"] != "4" || !got.ExpiresAt.Equal(base.Add(24*time.Hour+time.Second)) {
		t.Fatalf("get exact: %+v %v", got, err)
	}
	if got, err := st.GetEnforcementRecord(ctx, "enf_bbbb"); err != nil || got.ID != "enf_bbbb00000003" {
		t.Fatalf("get prefix: %+v %v", got, err)
	}
	if _, err := st.GetEnforcementRecord(ctx, "enf_aaaa"); !errors.Is(err, ErrAmbiguousEnforcementID) {
		t.Fatalf("ambiguous prefix: %v", err)
	}
	for _, id := range []string{"enf_bbb", "enf_eeee", "", "enf_%", "enf____"} {
		if _, err := st.GetEnforcementRecord(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("get %q: %v", id, err)
		}
	}

	// Update in place.
	upd := recs[2]
	upd.Status = core.EnforcementActive
	upd.UpdatedAt = base.Add(time.Hour)
	if err := st.PutEnforcementRecord(ctx, upd); err != nil {
		t.Fatal(err)
	}

	ids := func(f core.EnforcementFilter) []string {
		t.Helper()
		list, err := st.ListEnforcementRecords(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, r := range list {
			out = append(out, r.ID)
		}
		return out
	}
	check := func(name string, got []string, want ...string) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s: %v, want %v", name, got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("%s: %v, want %v", name, got, want)
			}
		}
	}
	check("all", ids(core.EnforcementFilter{}), "enf_cccc00000004", "enf_bbbb00000003", "enf_aaaa00000002", "enf_aaaa00000001")
	check("active", ids(core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementActive}}), "enf_cccc00000004", "enf_bbbb00000003", "enf_aaaa00000002")
	check("pending", ids(core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementPending}}))
	check("key", ids(core.EnforcementFilter{Key: "block_source|web-1|203.0.113.7"}), "enf_aaaa00000002", "enf_aaaa00000001")
	check("key and status", ids(core.EnforcementFilter{Key: "block_source|web-1|203.0.113.7", Statuses: []core.EnforcementStatus{core.EnforcementExpired, core.EnforcementFailed}}), "enf_aaaa00000001")
	check("limit", ids(core.EnforcementFilter{Limit: 2}), "enf_cccc00000004", "enf_bbbb00000003")

	if v, err := st.EnforcementState(ctx, "mode"); err != nil || v != "" {
		t.Fatalf("unset state: %q %v", v, err)
	}
	if err := st.SetEnforcementState(ctx, "mode", "observe"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetEnforcementState(ctx, "mode", "off"); err != nil {
		t.Fatal(err)
	}
	if v, _ := st.EnforcementState(ctx, "mode"); v != "off" {
		t.Fatalf("state: %q", v)
	}
	if err := st.SetEnforcementState(ctx, "mode", ""); err != nil {
		t.Fatal(err)
	}
	if v, _ := st.EnforcementState(ctx, "mode"); v != "" {
		t.Fatalf("cleared state: %q", v)
	}

	// Reopening keeps the records and re-runs migrations safely.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if got, err := st2.GetEnforcementRecord(ctx, "enf_cccc00000004"); err != nil || got.Key != "block_oob_egress|web-1|interactsh" {
		t.Fatalf("after reopen: %+v %v", got, err)
	}
}

// An action that cannot be read can be in effect. The lists, and with them the emergency stop, still have it.
func TestEnforcementRecordThatCannotBeRead(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	for _, tc := range []struct{ name, data, rules string }{
		{"cut off", `{"id":"enf_000000000002","status":"act`, ""},
		{"of a later version", `{"id":"enf_000000000002","status":7,"receipts":{"host.rules":"4"}}`, "4"},
		{"another one", `{"id":"enf_000000000003","status":"expired","receipts":{"host.rules":"9"}}`, ""},
		{"empty", `{}`, ""},
	} {
		st, err := Open(filepath.Join(t.TempDir(), "kyuu.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		for i, id := range []string{"enf_000000000001", "enf_000000000002", "enf_000000000003"} {
			if err := st.PutEnforcementRecord(ctx, core.EnforcementRecord{
				ID: id, Key: "block_source|web-1|" + id, Kind: "block_source", TargetID: "web-1", Subject: "203.0.113.7", Status: core.EnforcementActive,
				CreatedAt: now.Add(time.Duration(i) * time.Second), UpdatedAt: now, ExpiresAt: &exp,
			}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := st.db.Exec(`UPDATE enforcement_actions SET data = ? WHERE id = 'enf_000000000002'`, tc.data); err != nil {
			t.Fatal(err)
		}
		recs, err := st.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementActive}})
		if err != nil || len(recs) != 3 || recs[0].Subject != "203.0.113.7" {
			t.Errorf("%s: %+v, %v", tc.name, recs, err)
			continue
		}
		bad := recs[1]
		if bad.ID != "enf_000000000002" || bad.Key != "block_source|web-1|enf_000000000002" || bad.Kind != "block_source" || bad.TargetID != "web-1" ||
			bad.Status != core.EnforcementActive || !bad.UpdatedAt.Equal(now) || bad.ExpiresAt == nil || !bad.ExpiresAt.Equal(exp) ||
			bad.Receipts["host.rules"] != tc.rules || !strings.Contains(bad.Error, "cannot be read") {
			t.Errorf("%s: %+v", tc.name, bad)
		}
		next := bad
		next.Status, next.UpdatedAt = core.EnforcementRolledBack, now.Add(time.Second)
		if ok, err := st.SwapEnforcementRecord(ctx, next, bad); err != nil || !ok {
			t.Errorf("%s: it cannot be ended: %v, %v", tc.name, ok, err)
		}
	}
}
