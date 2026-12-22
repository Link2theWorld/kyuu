package collectors

import (
	"strconv"
	"strings"
)

// Facts of the win_web_files section.
const (
	// FactWindowsWebRoot is one IIS site directory with its script files.
	FactWindowsWebRoot = "windows.web_root"
	// FactWindowsProbeArtifact is a file or directory with a name that an attack framework uses.
	FactWindowsProbeArtifact = "windows.probe_artifact"
)

const (
	winMaxWebRoots  = 48
	winMaxWebFiles  = 1000
	winMaxWebProbes = 100
)

// buildWebFiles lists script files per site directory. Collectors without the section leave no fact, and
// windows.collection names the section as missing.
func (b *winFactBuilder) buildWebFiles() {
	sec := b.snap.section(WinSectionWebFiles)
	if sec == nil {
		return
	}
	files := make(map[string][]map[string]any)
	for i, r := range sec.recs("file") {
		if i >= winMaxWebFiles {
			break
		}
		path := cleanWindowsText(r.f(1), winMaxPathRunes)
		if path == "" {
			continue
		}
		size, err := strconv.ParseInt(strings.TrimSpace(r.f(6)), 10, 64)
		if err != nil || size < 0 {
			size = 0
		}
		f := map[string]any{
			"path": path, "owner_sid": normalizeSID(r.f(2)), "owner": cleanWindowsText(r.f(3), 128), "size_bytes": size,
			"sha256": cleanToken(r.f(7), 64), "content_read": r.f(8) != "" && r.f(8) != "unread", "markers": []string{},
		}
		for k, v := range map[string]string{"modified_at": r.f(4), "created_at": r.f(5)} {
			if ts, ok := parseFlexibleTimestamp(v); ok {
				f[k] = ts.UTC().Format("2006-01-02T15:04:05Z")
			}
		}
		if r.f(8) != "none" && r.f(8) != "unread" {
			var marks []string
			for _, m := range winList(r.f(8), 16, 48) {
				marks = append(marks, cleanToken(m, 48))
			}
			f["markers"] = marks
		}
		root := strings.ToLower(cleanWindowsText(r.f(0), winMaxPathRunes))
		files[root] = append(files[root], f)
	}
	for i, r := range sec.recs("root") {
		if i >= winMaxWebRoots {
			break
		}
		path := cleanWindowsText(r.f(0), winMaxPathRunes)
		if path == "" {
			continue
		}
		list := files[strings.ToLower(path)]
		if list == nil {
			list = []map[string]any{}
		}
		b.add(FactWindowsWebRoot, strings.ToLower(path), map[string]any{
			"path": path, "source": cleanToken(r.f(1), 24), "state": cleanToken(r.f(2), 16), "files": list,
		})
	}
	for i, r := range sec.recs("probe") {
		if i >= winMaxWebProbes {
			break
		}
		path := cleanWindowsText(r.f(0), winMaxPathRunes)
		if path == "" {
			continue
		}
		data := map[string]any{"path": path, "kind": cleanToken(r.f(1), 8)}
		if ts, ok := parseFlexibleTimestamp(r.f(2)); ok {
			data["modified_at"] = ts.UTC().Format("2006-01-02T15:04:05Z")
		}
		b.add(FactWindowsProbeArtifact, strings.ToLower(path), data)
	}
}
