package forensics

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Docker Engine /containers/{id}/changes filesystem change kinds.
const (
	DockerChangeModified = 0
	DockerChangeAdded    = 1
	DockerChangeDeleted  = 2
)

const (
	maxDockerChangesBytes = 16 << 20 // 16 MiB bound
	maxTemporaryFiles     = 100      // one request each
	maxAddedScripts       = 25
)

// ErrDirectDockerSocketForbidden is returned when a caller attempts to use unix:///var/run/docker.sock directly.
var ErrDirectDockerSocketForbidden = errors.New("forensics: direct docker.sock access prohibited; use read-only HTTP docker-socket-proxy")

// DockerFSChange matches one element of Docker Engine GET /containers/{id}/changes JSON output.
type DockerFSChange struct {
	Path string `json:"Path"`
	Kind int    `json:"Kind"`
}

// ContainerDiffItem represents a typed, security-classified container upperdir filesystem change.
type ContainerDiffItem struct {
	ContainerID   string         `json:"container_id"`
	ContainerName string         `json:"container_name,omitempty"`
	Image         string         `json:"image,omitempty"`
	Kind          int            `json:"kind"`
	ChangeType    string         `json:"change_type"` // "modified", "added", "deleted"
	Path          string         `json:"path"`
	Category      string         `json:"category"` // "webshell", "dropped_binary", "identity_tamper", "ld_preload", "log_tamper", "other"
	Suspicious    bool           `json:"suspicious"`
	Severity      core.RiskLevel `json:"severity"`
	Reason        string         `json:"reason,omitempty"`
}

var (
	// Entrypoints write the settings of a page into .js files, and only browsers run those.
	webshellExtensions = stringSet(".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".php8", ".phar",
		".jsp", ".jspx", ".war", ".aspx", ".ashx", ".asmx", ".ascx", ".py", ".cgi", ".pl")

	webrootPrefixes = []string{
		"/var/www/",
		"/usr/share/nginx/",
		"/srv/www/",
		"/srv/http/",
		"/htdocs/",
		"/inetpub/wwwroot/",
		"/usr/local/apache2/htdocs/",
		"/app/public/",
		"/app/web/",
		"/app/www/",
		"/var/lib/tomcat",
	}

	systemBinPrefixes = []string{
		"/usr/local/bin/",
		"/usr/local/sbin/",
		"/usr/bin/",
		"/usr/sbin/",
		"/bin/",
		"/sbin/",
	}
)

// ChangeKindLabel converts a Docker change Kind integer (0, 1, 2) to a canonical label.
func ChangeKindLabel(kind int) string {
	switch kind {
	case DockerChangeModified:
		return "modified"
	case DockerChangeAdded:
		return "added"
	case DockerChangeDeleted:
		return "deleted"
	default:
		return "unknown"
	}
}

// ParseDockerChangesJSON parses Docker Engine read-only GET /containers/{id}/changes JSON
// and flags scripts in web roots, programs in temporary and system directories, and files that decide who can log in
// or what every program loads.
func ParseDockerChangesJSON(containerID, containerName, image string, raw []byte) ([]ContainerDiffItem, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	var changes []DockerFSChange
	if err := json.Unmarshal([]byte(trimmed), &changes); err != nil {
		return nil, fmt.Errorf("forensics: decode docker container changes json: %w", err)
	}
	return classifyDockerFSChanges(containerID, containerName, image, changes), nil
}

// ParseDockerDiffText parses CLI-style `docker diff` lines (e.g. "A /var/www/html/cmd.php", "C /etc/passwd", "D /var/log/auth.log").
func ParseDockerDiffText(containerID, containerName, image, raw string) []ContainerDiffItem {
	var changes []DockerFSChange
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) < 3 || line[1] != ' ' {
			continue
		}
		p := strings.TrimSpace(line[2:])
		if !strings.HasPrefix(p, "/") {
			continue
		}
		var kind int
		switch line[0] {
		case 'C', 'M':
			kind = DockerChangeModified
		case 'A':
			kind = DockerChangeAdded
		case 'D':
			kind = DockerChangeDeleted
		default:
			continue
		}
		changes = append(changes, DockerFSChange{Path: p, Kind: kind})
	}
	return classifyDockerFSChanges(containerID, containerName, image, changes)
}

func classifyDockerFSChanges(containerID, containerName, image string, changes []DockerFSChange) []ContainerDiffItem {
	if len(changes) == 0 {
		return nil
	}
	cid := core.SanitizeUntrustedText(strings.TrimSpace(containerID), 128)
	cname := core.SanitizeUntrustedText(strings.TrimPrefix(strings.TrimSpace(containerName), "/"), 128)
	if cid == "" {
		cid = cname
	}
	if cname == "" {
		cname = cid
	}
	img := core.SanitizeUntrustedText(strings.TrimSpace(image), 200)

	// Identify intermediate parent directories emitted by overlay2 whenever a child path changes.
	normalized := make([]DockerFSChange, 0, len(changes))
	parentDirs := make(map[string]bool, len(changes)*2)
	for _, ch := range changes {
		cleanPath := normalizeContainerPath(ch.Path)
		if cleanPath == "" || cleanPath == "/" {
			continue
		}
		normalized = append(normalized, DockerFSChange{Path: cleanPath, Kind: ch.Kind})
		dir := path.Dir(cleanPath)
		for dir != "." && dir != "/" {
			parentDirs[dir] = true
			dir = path.Dir(dir)
		}
	}

	out := make([]ContainerDiffItem, 0, len(normalized))
	for _, ch := range normalized {
		if parentDirs[ch.Path] {
			// Intermediate directory marker for a deeper changed file; skip noisy directory node.
			continue
		}
		item := classifySingleContainerChange(cid, cname, img, ch)
		out = append(out, item)
	}
	scripts := 0
	for _, item := range out {
		if item.Category == "webshell" {
			scripts++
		}
	}
	// Images and administrators install packages into a running container. So do attackers, which leaves it worth a look.
	if slices.ContainsFunc(normalized, func(ch DockerFSChange) bool { return packageDatabases[ch.Path] }) {
		for i := range out {
			if out[i].Reason == systemProgram {
				out[i].Severity = core.RiskMedium
			}
		}
	}
	// Many images install their application when they start.
	if scripts > maxAddedScripts {
		for i := range out {
			if out[i].Category == "webshell" && !inUploadDir(out[i].Path) {
				out[i].Suspicious, out[i].Severity, out[i].Reason = false, core.RiskPass, ""
			}
		}
	}
	return out
}

func inUploadDir(file string) bool {
	return slices.ContainsFunc(strings.Split(strings.ToLower(path.Dir(file)), "/"), func(dir string) bool { return uploadDirNames[dir] })
}

func normalizeContainerPath(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	return path.Clean(trimmed)
}

func classifySingleContainerChange(cid, cname, img string, ch DockerFSChange) ContainerDiffItem {
	safePath := core.SanitizeUntrustedText(ch.Path, 256)
	item := ContainerDiffItem{
		ContainerID:   cid,
		ContainerName: cname,
		Image:         img,
		Kind:          ch.Kind,
		ChangeType:    ChangeKindLabel(ch.Kind),
		Path:          safePath,
		Category:      "other",
		Suspicious:    false,
		Severity:      core.RiskPass,
	}

	sign := func(category string, severity core.RiskLevel, reason string) {
		item.Category, item.Suspicious, item.Severity, item.Reason = category, true, severity, reason
	}
	lowerPath := strings.ToLower(ch.Path)

	if ch.Kind == DockerChangeDeleted {
		switch lowerPath {
		case "/var/log/auth.log", "/var/log/secure", "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog":
			sign("log_tamper", core.RiskHigh, "The log of the logins was deleted.")
		}
		return item
	}
	switch {
	case lowerPath == "/etc/ld.so.preload":
		sign("ld_preload", core.RiskCritical, "It loads a library into every program of the container.")
	// Entrypoints change passwd and shadow to run as the account of a volume.
	case lowerPath == "/etc/sudoers", strings.HasPrefix(lowerPath, "/etc/sudoers.d/"), strings.HasSuffix(lowerPath, "/.ssh/authorized_keys"):
		sign("identity_tamper", core.RiskHigh, "It decides who can log in or become administrator.")
	case isContainerWebrootPath(lowerPath) && webshellExtensions[path.Ext(lowerPath)]:
		if writtenByApplication(lowerPath) {
			return item
		}
		sign("webshell", core.RiskCritical, "It is a script that visitors of the website can start.")
	case inTemporaryDir(lowerPath):
		item.Category = "dropped_binary"
		if programExtensions[path.Ext(lowerPath)] && !unpackedLibraryRe.MatchString(lowerPath) {
			sign(item.Category, core.RiskHigh, temporaryProgram)
		}
	case slices.ContainsFunc(systemBinPrefixes, func(dir string) bool { return strings.HasPrefix(lowerPath, dir) }):
		sign("dropped_binary", core.RiskHigh, systemProgram)
	}
	return item
}

const (
	temporaryProgram = "It is a program in a temporary directory."
	systemProgram    = "It is a program in a directory of the system."
)

// packageDatabases change when a package manager installs something.
var packageDatabases = stringSet("/var/lib/dpkg/status", "/lib/apk/db/installed", "/usr/lib/apk/db/installed",
	"/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages", "/usr/lib/sysimage/rpm/rpmdb.sqlite")

// unpackedLibraryRe matches what runtimes unpack into the temporary directory and mark as executable: native libraries of
// Java packages, and the scripts of Yarn.
var unpackedLibraryRe = regexp.MustCompile(`^/tmp/(?:\S*/)?(?:sqlite-[0-9.]+-[0-9a-f-]+-(?:lib)?sqlitejdbc\.so|snappy-[0-9.]+-[0-9a-f-]+-libsnappyjava\.so|` +
	`libnetty_\S+\.so|jna-?[0-9]+/jna[0-9]+\.tmp|liblz4-java\S*\.so|libzstd-jni\S*\.so|librocksdbjni\S*\.so|libconscrypt\S*\.so|(?:lib)?jansi-?\S*\.so|` +
	`yarn--[0-9]+-[0-9.]+/(?:node|yarn))$`)

// compiledNameRe matches the names that template engines give to the scripts they compile.
var compiledNameRe = regexp.MustCompile(`^[0-9a-f]{32,}(?:_[0-9]+)?(?:\.file\.\S+)?$|%%`)

// settingsFileRe matches the files that applications write when they are set up, in the places where they look for them.
var settingsFileRe = regexp.MustCompile(`/(?:html|www|public|web|htdocs)/(?:wp-config|localsettings|configuration|config|config\.inc)\.php$|` +
	`/html/config/(?:config|autoconfig)\.php$|/sites/default/settings\.php$|/wp-content/(?:object-cache|advanced-cache|wp-cache-config)\.php$|` +
	`/bootstrap/cache/(?:packages|services|config|events|routes-v7)\.php$`)

// writtenByApplication reports whether a script in a web root is one that applications write themselves: their settings,
// and compiled templates in a cache.
func writtenByApplication(lowerPath string) bool {
	dirs := strings.Split(path.Dir(lowerPath), "/")
	name := path.Base(lowerPath)
	if inUploadDir(lowerPath) {
		return false
	}
	if settingsFileRe.MatchString(lowerPath) {
		return true
	}
	return slices.ContainsFunc(dirs, func(dir string) bool { return cacheDirNames[dir] }) && compiledNameRe.MatchString(scriptStem(name))
}

var programExtensions = stringSet(".sh", ".elf", ".bin", ".py", ".pl", ".rb", ".php", ".out", ".exe")

func isContainerWebrootPath(lowerPath string) bool {
	for _, prefix := range webrootPrefixes {
		if strings.HasPrefix(lowerPath, prefix) {
			return true
		}
	}
	// Also handle /opt/<service>/public/... or /opt/<service>/www/... or /srv/<service>/public/...
	if (strings.HasPrefix(lowerPath, "/opt/") || strings.HasPrefix(lowerPath, "/srv/")) &&
		(strings.Contains(lowerPath, "/public/") || strings.Contains(lowerPath, "/www/") ||
			strings.Contains(lowerPath, "/htdocs/") || strings.Contains(lowerPath, "/html/") ||
			strings.Contains(lowerPath, "/webapps/")) {
		return true
	}
	return false
}

type dockerProxyContainerSummary struct {
	ID    string   `json:"Id"`
	Names []string `json:"Names"`
	Image string   `json:"Image"`
}

// AddContainerDiffs queries a read-only HTTP docker-socket-proxy (/containers/json and /containers/{id}/changes)
// without ever touching unix:///var/run/docker.sock directly or issuing mutating calls. A container whose
// changes cannot be read is listed in s.Unread.
func (s *Snapshot) AddContainerDiffs(ctx context.Context, client *http.Client, dockerProxyURL string) error {
	rawURL := strings.TrimSpace(dockerProxyURL)
	if rawURL == "" {
		return nil
	}
	lowerURL := strings.ToLower(rawURL)
	if strings.HasPrefix(lowerURL, "unix://") || strings.Contains(lowerURL, "docker.sock") {
		return ErrDirectDockerSocketForbidden
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("forensics: invalid docker_proxy_url %q", rawURL)
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	base := strings.TrimRight(rawURL, "/")

	listBody, err := getReadOnlyJSON(ctx, client, base+"/containers/json")
	if err != nil {
		return err
	}
	var summaries []dockerProxyContainerSummary
	if err := json.Unmarshal(listBody, &summaries); err != nil {
		return fmt.Errorf("forensics: decode /containers/json: %w", err)
	}

	sort.Slice(summaries, func(i, j int) bool {
		return summaries[i].ID < summaries[j].ID
	})

	raw := s.RawSections["container_diffs"]
	if raw != "" && !strings.HasSuffix(raw, "\n") {
		raw += "\n"
	}
	for _, c := range summaries {
		if strings.TrimSpace(c.ID) == "" {
			continue
		}
		cname := c.ID
		if len(c.Names) > 0 && strings.TrimSpace(c.Names[0]) != "" {
			cname = strings.TrimPrefix(strings.TrimSpace(c.Names[0]), "/")
		} else if len(cname) > 12 {
			cname = cname[:12]
		}
		diffBody, err := getReadOnlyJSON(ctx, client, base+"/containers/"+url.PathEscape(c.ID)+"/changes")
		if err == nil {
			var items []ContainerDiffItem
			raw += fmt.Sprintf("[container=%s format=docker_changes_json]\n%s\n", cname, SanitizeRawForensicText(string(diffBody)))
			items, err = ParseDockerChangesJSON(c.ID, cname, c.Image, diffBody)
			judgeTemporaryFiles(ctx, client, base+"/containers/"+url.PathEscape(c.ID), items)
			s.ContainerDiffs = append(s.ContainerDiffs, items...)
		}
		if err != nil {
			s.Unread = append(s.Unread, fmt.Sprintf("changes in container %s: %s", core.SanitizeUntrustedText(cname, 128), core.SourceErrorText(err.Error())))
		}
	}
	if raw != "" {
		if s.RawSections == nil {
			s.RawSections = make(map[string]string)
		}
		s.RawSections["container_diffs"] = raw
	}
	return nil
}

// judgeTemporaryFiles asks which of the files in temporary directories can be started. Their names say little: programs
// leave caches and sessions there, and miners are called like kernel threads.
func judgeTemporaryFiles(ctx context.Context, client *http.Client, container string, items []ContainerDiffItem) {
	asked := 0
	for i := range items {
		item := &items[i]
		if item.Kind == DockerChangeDeleted || !inTemporaryDir(item.Path) || asked == maxTemporaryFiles {
			continue
		}
		asked++
		mode, err := containerFileMode(ctx, client, container, item.Path)
		if err != nil {
			continue
		}
		item.Suspicious, item.Severity, item.Reason = false, core.RiskPass, ""
		if mode.IsRegular() && mode&0o111 != 0 && !unpackedLibraryRe.MatchString(strings.ToLower(item.Path)) {
			item.Suspicious, item.Severity, item.Reason = true, core.RiskHigh, temporaryProgram
		}
	}
}

func containerFileMode(ctx context.Context, client *http.Client, container, file string) (os.FileMode, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, container+"/archive?path="+url.QueryEscape(file), nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := base64.StdEncoding.DecodeString(resp.Header.Get("X-Docker-Container-Path-Stat"))
	if err != nil {
		return 0, err
	}
	var stat struct {
		Mode os.FileMode `json:"mode"`
	}
	err = json.Unmarshal(raw, &stat)
	return stat.Mode, err
}

func getReadOnlyJSON(ctx context.Context, client *http.Client, endpoint string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("forensics: docker proxy GET %s returned HTTP %d", endpoint, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxDockerChangesBytes))
}
