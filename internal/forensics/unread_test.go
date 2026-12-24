package forensics

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// partialHost is a host where the login account could not read the programs of other users, the
// connections, or the login log.
func partialHost(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for path, content := range map[string]string{
		"etc/passwd":            "root:x:0:0:root:/root:/bin/sh\n",
		"proc/1/status":         "PPid:\t0\nUid:\t0\t0\t0\t0\n",
		"proc/1/comm":           "systemd\n",
		"proc/1/exe_target":     "/usr/lib/systemd/systemd\n",
		"proc/2/status":         "PPid:\t0\nUid:\t0\t0\t0\t0\n",
		"proc/2/comm":           "kthreadd\n",
		"proc/15/status":        "PPid:\t2\nUid:\t0\t0\t0\t0\n",
		"proc/15/comm":          "ksoftirqd/0\n",
		"proc/812/status":       "PPid:\t1\nUid:\t0\t0\t0\t0\n",
		"proc/812/comm":         "sshd\n",
		"network/neighbors.txt": "192.0.2.1 dev eth0 lladdr 52:54:00:12:34:56 REACHABLE\n",
	} {
		writeFixtureFile(t, root, path, content, 0o644)
	}
	return root
}

func TestSnapshotListsWhatWasNotRead(t *testing.T) {
	complete, _, _ := buildCompromisedFixture(t)
	for _, tc := range []struct {
		root string
		want []string
	}{
		{complete, nil},
		{partialHost(t), []string{"programs: path not readable for 1 of 4 processes", "connections: no output", "login log: no output"}},
		{t.TempDir(), []string{"processes: no output", "connections: no output", "login log: no output"}},
	} {
		snap, _, err := CollectFromFixture(context.Background(), "web-01", tc.root)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(snap.Unread, tc.want) || snap.EndedIn != "" {
			t.Errorf("unread %q, ended in %q, want %q", snap.Unread, snap.EndedIn, tc.want)
		}
		if got := snap.Empty(); got != (len(tc.want) == 3 && len(snap.Processes) == 0) {
			t.Errorf("empty = %t with %+v", got, snap)
		}

		stix, err := ExportSTIX21("case-1", AnalyzeSnapshot(snap))
		if err != nil {
			t.Fatal(err)
		}
		if got := incidentDescription(t, stix); strings.Contains(got, " Not read: "+strings.Join(tc.want, "; ")+".") != (tc.want != nil) {
			t.Errorf("STIX incident %q, want not read %q", got, tc.want)
		}
	}
}

func TestSnapshotNotesOutputThatEndedEarly(t *testing.T) {
	raw, err := runEmbeddedScriptOnFixture(context.Background(), partialHost(t))
	if err != nil {
		t.Fatal(err)
	}
	cut, _, _ := strings.Cut(raw, "===KYUU_FORENSIC:container_diffs===")
	snap, _, err := ParseForensicStream("web-01", cut)
	if err != nil || snap.EndedIn != "persistence" {
		t.Fatalf("ended in %q, %v", snap.EndedIn, err)
	}
	stix, err := ExportSTIX21("case-1", AnalyzeSnapshot(snap))
	if err != nil {
		t.Fatal(err)
	}
	if got := incidentDescription(t, stix); !strings.Contains(got, " The collector output ended early, in persistence.") {
		t.Errorf("STIX incident %q", got)
	}
}

func TestContainerDiffsNameContainersThatWereNotRead(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			_, _ = w.Write([]byte(`[{"Id":"a1","Names":["/api"]},{"Id":"b2","Names":["/web"]},{"Id":"c3","Names":["/db"]}]`))
		case "/containers/a1/changes":
			w.WriteHeader(http.StatusForbidden)
		case "/containers/b2/changes":
			_, _ = w.Write([]byte(`[{"Path":"/var/www/html/shell.php","Kind":1}]`))
		default:
			_, _ = w.Write([]byte(`not json`))
		}
	}))
	defer proxy.Close()

	col := NewForensicCollector(nil, proxy.Client())
	snap, _, err := col.CollectSnapshot(context.Background(), core.TargetConfig{ID: "web-01", FixturePath: partialHost(t), DockerProxyURL: proxy.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.ContainerDiffs) != 1 || snap.ContainerDiffs[0].ContainerName != "web" {
		t.Errorf("container diffs: %+v", snap.ContainerDiffs)
	}
	var containers []string
	for _, part := range snap.Unread {
		if name, reason, ok := strings.Cut(part, ": "); ok && strings.HasPrefix(name, "changes in container ") {
			containers = append(containers, strings.TrimPrefix(name, "changes in container "))
			if reason == "" {
				t.Errorf("no reason in %q", part)
			}
		}
	}
	if !reflect.DeepEqual(containers, []string{"api", "db"}) {
		t.Errorf("containers not read: %q", snap.Unread)
	}
}

func incidentDescription(t *testing.T, stix []byte) string {
	t.Helper()
	var doc struct {
		Objects []struct {
			Type        string `json:"type"`
			Description string `json:"description"`
		} `json:"objects"`
	}
	if err := json.Unmarshal(stix, &doc); err != nil {
		t.Fatal(err)
	}
	for _, o := range doc.Objects {
		if o.Type == "incident" {
			return o.Description
		}
	}
	t.Fatal("no incident in the STIX bundle")
	return ""
}
