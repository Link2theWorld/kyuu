package credfile

import (
	"bufio"
	"context"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// homeSpec is one well-known credential file relative to a home directory. The list
// mirrors the cred_try calls in cred_home() of scripts/kyuu-readonly-collect.sh.
type homeSpec struct {
	Class string
	Mode  string
	Rel   string
}

var homeCatalog = []homeSpec{
	{ClassClaudeCode, ModeJSON, ".claude/.credentials.json"},
	{ClassClaudeConfig, ModeJSON, ".claude.json"},
	{ClassClaudeConfig, ModeJSON, ".claude/settings.json"},
	{ClassClaudeConfig, ModeJSON, ".claude/settings.local.json"},
	{ClassCodexCLI, ModeJSON, ".codex/auth.json"},
	{ClassMCPConfig, ModeJSON, ".cursor/mcp.json"},
	{ClassMCPConfig, ModeJSON, ".vscode/mcp.json"},
	{ClassMCPConfig, ModeJSON, ".mcp.json"},
	{ClassMCPConfig, ModeJSON, ".config/Claude/claude_desktop_config.json"},
	{ClassMCPConfig, ModeJSON, ".codeium/windsurf/mcp_config.json"},
	{ClassGcloudADC, ModeJSON, ".config/gcloud/application_default_credentials.json"},
	{ClassAWSCLI, ModeKV, ".aws/credentials"},
	{ClassAzureCLI, ModeKV, ".azure/credentials"},
	{ClassAzureCLI, ModeJSON, ".azure/accessTokens.json"},
	{ClassAzureCLI, ModeJSON, ".azure/msal_token_cache.json"},
	{ClassAzureCLI, ModeJSON, ".azure/service_principal_entries.json"},
	{ClassOCICLI, ModeKV, ".oci/config"},
	{ClassKubeconfig, ModeKV, ".kube/config"},
	{ClassGitCredentials, ModeGitCred, ".git-credentials"},
	{ClassGitCredentials, ModeGitCred, ".config/git/credentials"},
}

// HomeCatalog returns a copy of the fixed home-relative catalog (class, mode, relative path).
func HomeCatalog() [][3]string {
	out := make([][3]string, 0, len(homeCatalog))
	for _, s := range homeCatalog {
		out = append(out, [3]string{s.Class, s.Mode, s.Rel})
	}
	return out
}

// gatewayFileNames are the LLM gateway config names checked in candidate directories.
var gatewayFileNames = []string{
	"config.yaml", "config.yml", "litellm_config.yaml", "litellm-config.yaml",
	"proxy_config.yaml", "proxy_server_config.yaml",
}

// Result is the outcome of Discover.
type Result struct {
	Files []FileRecord
	// Handled holds the on-disk paths analyzed here, so generic scanners can skip them.
	Handled map[string]bool
	Homes   int
}

// IsHandled reports whether the on-disk path p was analyzed by Discover.
func (r Result) IsHandled(p string) bool {
	return r.Handled[filepath.Clean(p)]
}

// Discover walks the credential catalog under root (a fixture tree or "/" for the local
// host): home directories listed in <root>/etc/passwd plus fixed system locations. It
// never follows symlinks below a home or base directory, never leaves root through a
// symlinked home or base directory, and reads at most MaxParseBytes per file. Paths in
// the result are virtual (relative to root, starting with "/").
func Discover(ctx context.Context, root string) Result {
	d := &discoverer{ctx: ctx, root: strings.TrimSuffix(root, "/"), res: Result{Handled: make(map[string]bool)}}
	d.realRoot = physicalRoot(d.root)
	d.homes(filepath.Join(root, "etc", "passwd"))
	d.system()
	return d.res
}

type discoverer struct {
	ctx      context.Context
	root     string
	realRoot string // physical root; "" when root is the live filesystem
	nfiles   int
	res      Result
}

func (d *discoverer) cancelled() bool {
	return d.ctx != nil && d.ctx.Err() != nil
}

// physicalRoot mirrors CRED_ROOT_REAL in emit_credential_files(): the root with symlinks
// resolved, or "" for the live filesystem.
func physicalRoot(root string) string {
	if root == "" {
		return ""
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return filepath.Clean(root)
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return abs
	}
	if real == "/" {
		return ""
	}
	return real
}

// inRoot mirrors cred_inroot(): under a fixture root, dir must be enterable and resolve
// inside the root once symlinks are followed.
func (d *discoverer) inRoot(dir string) bool {
	if d.realRoot == "" {
		return true
	}
	if _, err := os.Stat(dir + "/."); err != nil {
		return false
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return false
	}
	return real == d.realRoot || strings.HasPrefix(real, d.realRoot+"/")
}

func (d *discoverer) homes(passwdPath string) {
	fh, err := os.Open(passwdPath)
	if err != nil {
		return
	}
	defer fh.Close()
	seen := make(map[string]bool)
	r := bufio.NewReader(io.LimitReader(fh, 8<<20))
	for {
		if d.cancelled() {
			return
		}
		line, readErr := r.ReadString('\n')
		line = strings.TrimSuffix(line, "\n")
		if line != "" {
			fields := strings.SplitN(line, ":", 7)
			user, home := fields[0], ""
			if len(fields) >= 6 {
				home = fields[5]
			}
			if h := d.realHome(home); h != "" && !seen[h] {
				seen[h] = true
				d.res.Homes++
				if d.res.Homes > MaxHomes {
					return
				}
				if !safeDisplay(user) {
					user = "-"
				}
				d.home(h, user)
			}
		}
		if readErr != nil {
			return
		}
	}
}

// realHome mirrors emit_credential_files(): a home directory without links, as seen from the root, or "" for one that is
// closed, outside or none.
func (d *discoverer) realHome(h string) string {
	switch {
	case h == "" || h == "/" || h == "/proc" || h == "/sys" || h == "/dev":
		return ""
	case strings.HasPrefix(h, "/proc/") || strings.HasPrefix(h, "/sys/") || strings.HasPrefix(h, "/dev/"):
		return ""
	case !strings.HasPrefix(h, "/"):
		return ""
	}
	if _, err := os.Stat(d.root + h + "/."); err != nil {
		return ""
	}
	abs, err := filepath.Abs(d.root + h)
	if err != nil {
		return ""
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return ""
	}
	h, inside := strings.CutPrefix(real, d.realRoot)
	if !inside || len(h) < 2 || h[0] != '/' || !safeDisplay(h) {
		return ""
	}
	return h
}

func (d *discoverer) home(h, user string) {
	realBase := d.root + h
	for _, s := range homeCatalog {
		d.file(realBase+"/"+s.Rel, h+"/"+s.Rel, s.Class, s.Mode, user, realBase, h)
	}
	for _, m := range d.glob(realBase+"/.oci", "*.pem") {
		d.file(m, h+strings.TrimPrefix(m, realBase), ClassOCIAPIKey, ModePEM, user, realBase, h)
	}
	for _, m := range d.glob(realBase+"/.ssh", "id_*") {
		if strings.HasSuffix(m, ".pub") {
			continue
		}
		d.file(m, h+strings.TrimPrefix(m, realBase), ClassSSHPrivateKey, ModePEM, user, realBase, h)
	}
	for _, sub := range []string{"", "/litellm", "/.litellm"} {
		d.gateway(realBase+sub, h+sub, user, realBase, h)
	}
}

func (d *discoverer) system() {
	r := d.root
	d.file(r+"/etc/rancher/k3s/k3s.yaml", "/etc/rancher/k3s/k3s.yaml", ClassKubeconfig, ModeKV, "-", r+"/etc/rancher/k3s", "/etc/rancher/k3s")
	d.file(r+"/etc/kubernetes/admin.conf", "/etc/kubernetes/admin.conf", ClassKubeconfig, ModeKV, "-", r+"/etc/kubernetes", "/etc/kubernetes")
	d.gateway(r+"/etc/litellm", "/etc/litellm", "-", r+"/etc/litellm", "/etc/litellm")
	d.gateway(r+"/app", "/app", "-", r+"/app", "/app")
	for _, parent := range []string{"/opt", "/srv", "/data/coolify/applications"} {
		for _, m := range d.glob(r+parent, "*") {
			li, err := os.Lstat(m)
			if err != nil || li.Mode()&os.ModeSymlink != 0 || !li.IsDir() {
				continue
			}
			disp := strings.TrimPrefix(m, r)
			if !safeDisplay(disp) {
				continue
			}
			d.gateway(m, disp, "-", m, disp)
		}
	}
}

// glob mirrors a shell glob "<dir>/<pattern>": sorted, no dot-files.
func (d *discoverer) glob(dir, pattern string) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if ok, _ := filepath.Match(pattern, name); ok {
			out = append(out, dir+"/"+name)
		}
	}
	sort.Strings(out)
	return out
}

func (d *discoverer) gateway(realDir, dispDir, user, realBase, dispBase string) {
	if info, err := os.Stat(realDir); err != nil || !info.IsDir() || !d.inRoot(realDir) {
		return
	}
	for _, name := range gatewayFileNames {
		p := realDir + "/" + name
		li, err := os.Lstat(p)
		if err != nil || li.Mode()&os.ModeSymlink != 0 || !li.Mode().IsRegular() {
			continue
		}
		head, err := readBounded(p)
		if err != nil || !IsGatewayConfig(head) {
			continue
		}
		d.file(p, dispDir+"/"+name, ClassLLMGateway, ModeKV, user, realBase, dispBase)
	}
}

// file mirrors cred_file(): checks, metadata, parent directories and analysis.
func (d *discoverer) file(realPath, disp, class, mode, user, realBase, dispBase string) {
	if d.cancelled() || d.nfiles >= MaxFiles || !safeDisplay(disp) {
		return
	}
	li, err := os.Lstat(realPath)
	if err != nil || li.Mode()&os.ModeSymlink != 0 || !li.Mode().IsRegular() {
		return
	}
	if !d.inRoot(realBase) || !noSymlinkBelow(realBase, strings.TrimPrefix(realPath, realBase+"/")) {
		return
	}
	content, err := readBounded(realPath)
	if err != nil {
		return
	}
	d.nfiles++
	d.res.Handled[filepath.Clean(realPath)] = true

	rec := FileRecord{
		Path:      disp,
		Class:     class,
		HomeUser:  cleanUser(user),
		Mode:      NormalizeMode(octalPerm(li.Mode())),
		Size:      li.Size(),
		MTimeUnix: li.ModTime().Unix(),
		Truncated: li.Size() > MaxParseBytes,
	}
	rec.UID, rec.GID = OwnerOf(li)
	rec.Parents = parentDirs(realBase, dispBase, strings.TrimPrefix(disp, dispBase+"/"))
	rec.Entries = Analyze(mode, content)
	d.res.Files = append(d.res.Files, rec)
}

// noSymlinkBelow mirrors cred_nolink(): no component of rel below base may be a symlink.
func noSymlinkBelow(base, rel string) bool {
	p := base
	for _, c := range strings.Split(rel, "/") {
		if c == "" {
			continue
		}
		p = p + "/" + c
		li, err := os.Lstat(p)
		if err != nil {
			return false
		}
		if li.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return true
}

// parentDirs mirrors cred_dirs(): the base directory (symlink followed, as with stat -L) and
// every directory below it on the way to the file (never symlinks, see noSymlinkBelow).
func parentDirs(realBase, dispBase, rel string) []DirInfo {
	var out []DirInfo
	add := func(realDir, dispDir string, follow bool) {
		stat := os.Lstat
		if follow {
			stat = os.Stat
		}
		li, err := stat(realDir)
		if err != nil {
			return
		}
		di := DirInfo{Path: dispDir, Mode: NormalizeMode(octalPerm(li.Mode()))}
		di.UID, di.GID = OwnerOf(li)
		out = append(out, di)
	}
	add(realBase, dispBase, true)
	parts := strings.Split(rel, "/")
	r, dd := realBase, dispBase
	for _, c := range parts[:len(parts)-1] {
		r, dd = r+"/"+c, dd+"/"+c
		add(r, dd, false)
	}
	return out
}

func octalPerm(m os.FileMode) string {
	const digits = "01234567"
	p := uint32(m.Perm())
	return string([]byte{digits[(p>>6)&7], digits[(p>>3)&7], digits[p&7]})
}

func readBounded(p string) ([]byte, error) {
	fh, err := openRegular(p)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	return io.ReadAll(io.LimitReader(fh, MaxParseBytes))
}
