package app

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/upkeep"
)

func (s *servedConsole) upkeep(what, contentType string, body io.Reader) (int, dashboard.HomeUpkeep, string) {
	s.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, s.url+"/api/v1/upkeep/"+what, body)
	req.Header.Set("Origin", s.url)
	req.Header.Set("X-Kyuu-Action", "1")
	req.Header.Set("Content-Type", contentType)
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Upkeep dashboard.HomeUpkeep `json:"upkeep"`
		Code   string               `json:"code"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		s.t.Fatal(err)
	}
	return resp.StatusCode, out.Upkeep, out.Code
}

func (s *servedConsole) upkeepNow() *dashboard.HomeUpkeep {
	s.t.Helper()
	var home struct {
		Upkeep *dashboard.HomeUpkeep `json:"upkeep"`
	}
	s.get("/api/v1/home", &home)
	return home.Upkeep
}

func jsonBody(t *testing.T, v any) io.Reader {
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(raw)
}

func backupForm(t *testing.T, password string, file []byte) (string, io.Reader) {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	_ = form.WriteField("password", password)
	part, err := form.CreateFormFile("file", "kyuu.backup")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write(file)
	_ = form.Close()
	return form.FormDataContentType(), &body
}

// The page makes a backup, and later puts it back while KYUU runs. A file with another password changes nothing.
func TestConsoleBacksUpAndRestores(t *testing.T) {
	dir := t.TempDir()
	g := GlobalOptions{ConfigPath: filepath.Join(dir, "kyuu.yaml"), Passphrase: "a passphrase", NonInteractive: true, NoLLM: true, NoColor: true, Version: "0.12.0"}
	cfg := core.DefaultConfig()
	cfg.Storage = core.StorageConfig{DBPath: filepath.Join(dir, "state", "kyuu.db"), VaultPath: filepath.Join(dir, "state", "vault.enc"), LedgerPath: filepath.Join(dir, "state", "audit_ledger.jsonl"), RetentionDays: 90}
	if err := core.SaveConfig(g.ConfigPath, &cfg); err != nil {
		t.Fatal(err)
	}
	setSecret := func(value string) {
		vault, err := security.OpenVault(cfg.Storage.VaultPath, g.Passphrase)
		if err == nil {
			err = vault.Set("key", value)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	setSecret("from before")
	s := serveConsole(t, g, ServeOptions{DashboardInteractive: true})

	if code, _, why := s.upkeep("backup", "application/json", jsonBody(t, map[string]string{"password": "short"})); code != http.StatusBadRequest || why != dashboard.CodeTooShort {
		t.Fatalf("backup with a short password = %d %s", code, why)
	}
	code, up, _ := s.upkeep("backup", "application/json", jsonBody(t, map[string]string{"password": backupTestPassword}))
	if code != http.StatusOK || up.Backup == nil || up.BackupAt != "" {
		t.Fatalf("backup = %d, %+v", code, up)
	}
	resp, err := http.Get(s.url + "/api/v1/upkeep/backup/" + up.Backup.ID)
	if err != nil {
		t.Fatal(err)
	}
	file, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || int64(len(file)) != up.Backup.Size {
		t.Fatalf("GET the backup = %d, %d bytes, %v", resp.StatusCode, len(file), err)
	}
	s.wait("a backup that counts, once somebody took it", func() bool { return s.upkeepNow().BackupAt != "" })

	setSecret("from after")
	kind, body := backupForm(t, "another password", file)
	if code, up, why := s.upkeep("open", kind, body); code != http.StatusBadRequest || why != dashboard.CodeBackupKey || up.Opened != nil {
		t.Fatalf("opened with a wrong password: %d %s", code, why)
	}
	kind, body = backupForm(t, backupTestPassword, file)
	if code, up, why := s.upkeep("open", kind, body); code != http.StatusOK || up.Opened == nil {
		t.Fatalf("open = %d %s", code, why)
	}
	if left, _ := filepath.Glob(filepath.Join(upkeepDir(&cfg), "restore-*", "secrets.json")); len(left) > 0 {
		t.Error("the secrets lie on the disk")
	}
	if code, _, why := s.upkeep("restore", "application/json", jsonBody(t, map[string]string{})); code != http.StatusOK {
		t.Fatalf("restore = %d %s", code, why)
	}
	s.openedAgain(2)
	now := s.upkeepNow() // the page answers a moment before KYUU has read its notes
	for end := time.Now().Add(10 * time.Second); (now == nil || now.Restored == nil) && time.Now().Before(end); now = s.upkeepNow() {
		time.Sleep(20 * time.Millisecond)
	}
	if now == nil || now.Restored == nil || now.Restored.Kept == "" {
		t.Fatalf("after the restore: %+v\n%s", now, s.out)
	}
	vault, err := security.OpenVault(cfg.Storage.VaultPath, g.Passphrase)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := vault.Get("key"); got != "from before" {
		t.Errorf("the vault has %q", got)
	}
	ledger, _ := os.ReadFile(cfg.Storage.LedgerPath)
	if !strings.Contains(string(ledger), "backup.restored") {
		t.Error("the ledger does not know of the restore")
	}
}

// KYUU asks other computers only after somebody has said so, and the address of the monitoring service stays a secret.
func TestUpkeepAsksOnlyWhenItMay(t *testing.T) {
	var asked, pinged atomic.Int32
	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		_, _ = io.WriteString(w, `[{"tag_name":"v0.13.0","published_at":"2026-12-28T00:00:00Z","body":"### Security fix"}]`)
	}))
	defer github.Close()
	monitor := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { pinged.Add(1) }))
	defer monitor.Close()

	dir := t.TempDir()
	t.Chdir(dir)
	g := GlobalOptions{Passphrase: "a passphrase", NonInteractive: true, NoLLM: true, NoColor: true, Version: "0.12.0", GitHubAPIBaseURL: github.URL}
	s := serveConsole(t, g, ServeOptions{DashboardInteractive: true})
	if up := s.upkeepNow(); up == nil || up.Releases != nil || up.Compare != nil || asked.Load() != 0 {
		t.Fatalf("before anybody chose: %+v, %d requests", up, asked.Load())
	}
	if code, _, why := s.upkeep("choose", "application/json", strings.NewReader(`{"releases":true}`)); code != http.StatusOK {
		t.Fatalf("choose = %d %s", code, why)
	}
	s.wait("news about the version", func() bool {
		up := s.upkeepNow()
		return up.Release != nil && up.Release.Version == "0.13.0" && up.Release.Security && up.Compare == nil
	})

	secret := monitor.URL + "/ping/a-secret-path"
	if code, up, why := s.upkeep("ping", "application/json", jsonBody(t, map[string]string{"url": secret})); code != http.StatusOK || !up.Ping || pinged.Load() == 0 {
		t.Fatalf("ping = %d %s, %+v", code, why, up)
	}
	for _, file := range []string{"kyuu.yaml", ".kyuu/audit_ledger.jsonl", ".kyuu/upkeep/notes.json"} {
		if raw, err := os.ReadFile(file); err != nil || bytes.Contains(raw, []byte("a-secret-path")) {
			t.Errorf("%s shows the address of the monitoring service, or is not there: %v", file, err)
		}
	}
	if strings.Contains(s.out.String(), "a-secret-path") {
		t.Error("the output shows the address of the monitoring service")
	}
}

// Programs that strangers reach have a pace of their own.
func TestComparePaces(t *testing.T) {
	at := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) time.Time { return at.Add(-d) }
	for name, tc := range map[string]struct {
		off            bool
		exposed, every string
		exposedAt      time.Time
		comparedAt     time.Time
		tried          time.Time
		now            bool // somebody pressed the button
		want           string
	}{
		"off":                         {off: true, want: ""},
		"never compared":              {want: "all"},
		"once a day, an hour later":   {exposedAt: ago(time.Hour), comparedAt: ago(time.Hour), tried: ago(time.Hour), want: ""},
		"once a day, a day later":     {exposedAt: ago(24 * time.Hour), comparedAt: ago(24 * time.Hour), tried: ago(24 * time.Hour), want: "all"},
		"hourly for the exposed":      {exposed: "1h", exposedAt: ago(time.Hour), comparedAt: ago(5 * time.Hour), tried: ago(time.Hour), want: "exposed"},
		"and all of them on time":     {exposed: "1h", every: "6h", exposedAt: ago(time.Hour), comparedAt: ago(6 * time.Hour), tried: ago(time.Hour), want: "all"},
		"no answer a minute ago":      {exposed: "1h", exposedAt: ago(3 * time.Hour), comparedAt: ago(30 * time.Hour), tried: ago(time.Minute), want: ""},
		"the button does not wait":    {exposedAt: ago(time.Minute), comparedAt: ago(time.Minute), tried: ago(time.Minute), now: true, want: "all"},
		"all of them more often even": {exposed: "24h", every: "1h", exposedAt: ago(time.Hour), comparedAt: ago(time.Hour), tried: ago(time.Hour), want: "all"},
	} {
		on := !tc.off
		u := &upkeeper{compareSoon: tc.now, compareTried: tc.tried, notes: upkeepNotes{ComparedAt: tc.comparedAt, ExposedAt: tc.exposedAt},
			choice: core.UpkeepConfig{CompareAdvisories: &on, CompareExposedEvery: tc.exposed, CompareEvery: tc.every}}
		got := ""
		if all, exposed := u.compareDue(at); all {
			got = "all"
		} else if exposed {
			got = "exposed"
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// A computer that wakes for seconds in its sleep, or that has no network yet, starts no audit: it would report every server
// as lost.
func TestAuditAfterSleepWaits(t *testing.T) {
	start := time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC)
	slept := func(at time.Time) *upkeep.Pause {
		return &upkeep.Pause{From: at.Add(-time.Hour), To: at, Why: upkeep.Slept}
	}
	online := false
	var w wakeUps
	beat := func(at time.Time, p *upkeep.Pause) bool { return w.settled(at, p, func() bool { return online }) }
	at := start
	for range 4 { // it falls asleep again before the next beat
		if beat(at, slept(at)) {
			t.Fatal("an audit began as the computer woke")
		}
		at = at.Add(time.Hour)
	}
	beat(at, slept(at))
	if beat(at.Add(time.Minute), nil) {
		t.Error("an audit began without a network")
	}
	online = true
	if !beat(at.Add(2*time.Minute), nil) {
		t.Error("no audit after the network came back")
	}
	if beat(at.Add(3*time.Minute), nil) {
		t.Error("a second audit for the same sleep")
	}
	online = false
	at = at.Add(time.Hour)
	beat(at, slept(at))
	for m := range 4 {
		beat(at.Add(time.Duration(m)*time.Minute), nil)
	}
	if beat(at.Add(4*time.Minute), nil) || !beat(at.Add(5*time.Minute), nil) {
		t.Error("servers that do not answer for five minutes are not looked at")
	}

	// The audit that is due at an interval waits too, and follows. A short sleep without one due is followed by none.
	online = true
	at = at.Add(6 * time.Minute)
	if beat(at, nil); !w.mayAudit(at.Add(30 * time.Second)) {
		t.Error("no audit while the computer is in use")
	}
	at = at.Add(4 * time.Minute) // too short for a pause
	if w.mayAudit(at) || beat(at.Add(20*time.Second), nil) || w.mayAudit(at.Add(30*time.Second)) || !beat(at.Add(80*time.Second), nil) {
		t.Error("an audit that was due as the computer woke did not wait, or was lost")
	}
	at = at.Add(6 * time.Minute)
	if beat(at, nil) || beat(at.Add(time.Minute), nil) || !w.mayAudit(at.Add(time.Minute)) {
		t.Error("an audit that nobody waits for, or a wait without end")
	}
	at = at.Add(5 * time.Minute)
	beat(at, nil)
	back := at.Add(-24 * time.Hour) // the clock was wrong as the computer woke
	if w.mayAudit(at) || beat(back, nil) || !beat(back.Add(time.Minute), nil) {
		t.Error("a clock that went back keeps the audits waiting")
	}
}
