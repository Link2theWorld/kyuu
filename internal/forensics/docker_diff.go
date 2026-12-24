package forensics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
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

const maxDockerChangesBytes = 16 << 20 // 16 MiB bound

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
	webshellExtensions = map[string]bool{
		".php":   true,
		".phtml": true,
		".php3":  true,
		".php4":  true,
		".php5":  true,
		".php7":  true,
		".php8":  true,
		".phar":  true,
		".jsp":   true,
		".jspx":  true,
		".war":   true,
		".aspx":  true,
		".ashx":  true,
		".asmx":  true,
		".ascx":  true,
		".py":    true,
		".js":    true,
		".mjs":   true,
		".cjs":   true,
		".cgi":   true,
		".pl":    true,
	}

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
// and flags webshells added/modified under webroots, dropped binaries in /tmp or /dev/shm or system bin paths,
// and tampered /etc/passwd, /etc/shadow, /etc/sudoers, or /etc/ld.so.preload inside running containers.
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
	return out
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

	lowerPath := strings.ToLower(ch.Path)
	baseName := path.Base(lowerPath)
	ext := strings.ToLower(path.Ext(lowerPath))

	if ch.Kind == DockerChangeDeleted {
		switch lowerPath {
		case "/var/log/auth.log", "/var/log/secure", "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog":
			item.Category = "log_tamper"
			item.Suspicious = true
			item.Severity = core.RiskHigh
			item.Reason = "audit/authentication log deleted inside running container (T1070.002)"
		}
		return item
	}

	// 1. Dynamic linker hijack (/etc/ld.so.preload)
	if lowerPath == "/etc/ld.so.preload" {
		item.Category = "ld_preload"
		item.Suspicious = true
		item.Severity = core.RiskCritical
		item.Reason = "dynamic linker hook /etc/ld.so.preload added or modified in container upperdir (T1574.006)"
		return item
	}

	// 2. Identity & privilege files tampered inside running container
	if lowerPath == "/etc/passwd" ||
		lowerPath == "/etc/shadow" ||
		lowerPath == "/etc/sudoers" ||
		strings.HasPrefix(lowerPath, "/etc/sudoers.d/") ||
		lowerPath == "/root/.ssh/authorized_keys" ||
		(strings.HasPrefix(lowerPath, "/home/") && strings.HasSuffix(lowerPath, "/.ssh/authorized_keys")) {
		item.Category = "identity_tamper"
		item.Suspicious = true
		item.Severity = core.RiskCritical
		item.Reason = "critical identity or privilege configuration modified inside running container (T1098)"
		return item
	}

	// 3. Webshell added or modified under webroot
	if isContainerWebrootPath(lowerPath) && webshellExtensions[ext] {
		item.Category = "webshell"
		item.Suspicious = true
		item.Severity = core.RiskCritical
		item.Reason = fmt.Sprintf("executable script/webshell (%s) %s under container webroot (T1505.003)", ext, item.ChangeType)
		return item
	}

	// 4. Dropped binaries / payloads in /dev/shm, /tmp, /var/tmp, or system binary directories
	if strings.HasPrefix(lowerPath, "/dev/shm/") {
		item.Category = "dropped_binary"
		item.Suspicious = true
		item.Severity = core.RiskCritical
		item.Reason = "file dropped into volatile shared-memory path /dev/shm inside running container (T1059 / T1505.003)"
		return item
	}

	if strings.HasPrefix(lowerPath, "/tmp/") || strings.HasPrefix(lowerPath, "/var/tmp/") {
		if isLikelyExecutableOrPayloadName(baseName, ext) {
			item.Category = "dropped_binary"
			item.Suspicious = true
			item.Severity = core.RiskCritical
			item.Reason = "dropped executable or payload staged in container temp directory"
			return item
		}
		item.Category = "dropped_binary"
		item.Suspicious = true
		item.Severity = core.RiskHigh
		item.Reason = "unexpected file written to container temp directory"
		return item
	}

	for _, sysBin := range systemBinPrefixes {
		if strings.HasPrefix(lowerPath, sysBin) {
			item.Category = "dropped_binary"
			item.Suspicious = true
			item.Severity = core.RiskCritical
			item.Reason = "binary or script added/modified in container system binary path"
			return item
		}
	}

	return item
}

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

func isLikelyExecutableOrPayloadName(baseName, ext string) bool {
	if strings.HasPrefix(baseName, ".") {
		return true
	}
	switch ext {
	case "", ".sh", ".elf", ".bin", ".so", ".py", ".pl", ".rb", ".php", ".out", ".exe":
		return true
	default:
		return false
	}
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
