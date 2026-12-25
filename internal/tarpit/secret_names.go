package tarpit

import (
	"slices"
	"strings"
)

// secretName is what the name of a file with passwords or keys tells.
type secretName struct {
	kind   string // files of one kind count once
	public bool   // sites publish files of that name on purpose as well
	folder bool   // it is one of the many files of a repository
}

const (
	kindGateway = "gateway" // the settings of an AI gateway
	kindBackup  = "backup"
	kindCompose = "compose"
)

var secretNames = map[string]secretName{
	".git-credentials": {kind: "git-credentials"}, ".netrc": {kind: "netrc"}, ".pgpass": {kind: "pgpass"}, ".my.cnf": {kind: "mysql"},
	".aws/credentials": {kind: "aws"}, ".kube/config": {kind: "kube"}, ".docker/config.json": {kind: "docker"}, ".htpasswd": {kind: "htpasswd"},
	".vscode/sftp.json": {kind: "sftp"}, "sftp-config.json": {kind: "sftp"}, ".ftpconfig": {kind: "sftp"},
	"id_rsa": {kind: "ssh"}, "id_dsa": {kind: "ssh"}, "id_ecdsa": {kind: "ssh"}, "id_ed25519": {kind: "ssh"},
	".ssh/id_rsa": {kind: "ssh"}, ".ssh/id_dsa": {kind: "ssh"}, ".ssh/id_ecdsa": {kind: "ssh"}, ".ssh/id_ed25519": {kind: "ssh"},
	"server.key": {kind: "key"}, "private.key": {kind: "key"}, "ssl.key": {kind: "key"}, "privkey.pem": {kind: "key"}, "private.pem": {kind: "key"},
	"credentials.json": {kind: "credentials"}, "secrets.json": {kind: "credentials"}, "secrets.yaml": {kind: "credentials"}, "secrets.yml": {kind: "credentials"},
	"service-account.json": {kind: "credentials"}, "serviceaccountkey.json": {kind: "credentials"},
	"terraform.tfstate": {kind: "terraform"}, "terraform.tfstate.backup": {kind: "terraform"},
	"litellm_config.yaml": {kind: kindGateway}, "litellm_config.yml": {kind: kindGateway},
	"config.yaml": {kind: kindGateway, public: true}, "config.yml": {kind: kindGateway, public: true},
	"docker-compose.yaml": {kind: kindCompose, public: true}, "docker-compose.yml": {kind: kindCompose, public: true},
}

// backupNames are the words in the names of archives and database dumps of a whole site.
var backupNames = map[string]bool{
	"backup": true, "backups": true, "database": true, "db": true, "dump": true, "htdocs": true, "html": true, "httpdocs": true,
	"mysql": true, "mysqldump": true, "public": true, "site": true, "sql": true, "web": true, "website": true, "www": true,
	"wwwroot": true,
}

// appFolders are the folders of a site in which people put an app. Code hosts, documentation and collections of settings
// show files with secret names in other folders, on purpose.
var appFolders = map[string]bool{
	"admin": true, "api": true, "app": true, "application": true, "backend": true, "backup": true, "backups": true, "blog": true,
	"client": true, "cms": true, "config": true, "core": true, "crm": true, "current": true, "dev": true, "docker": true,
	"frontend": true, "html": true, "laravel": true, "new": true, "old": true, "portal": true, "prod": true, "production": true,
	"public": true, "server": true, "service": true, "shop": true, "site": true, "src": true, "staging": true, "test": true,
	"web": true, "wordpress": true, "www": true,
}

// exampleWords are in the names of settings that hold no secrets.
var exampleWords = map[string]bool{
	"ci": true, "default": true, "defaults": true, "dist": true, "example": true, "examples": true, "sample": true,
	"schema": true, "template": true, "test": true, "tpl": true,
}

// emptySQLWords are in the names of SQL files that set up a database and hold nobody's data.
var emptySQLWords = map[string]bool{
	"create": true, "demo": true, "init": true, "install": true, "migration": true, "migrations": true, "seed": true,
	"setup": true, "structure": true, "tables": true, "update": true, "upgrade": true,
}

var archiveExtensions = map[string]bool{
	"7z": true, "bak": true, "bz2": true, "dump": true, "gz": true, "rar": true, "sql": true, "tar": true, "tgz": true,
	"xz": true, "zip": true, "zst": true,
}

// pageExtensions are of files that a site compresses for its visitors.
var pageExtensions = map[string]bool{
	"css": true, "csv": true, "htm": true, "html": true, "js": true, "json": true, "map": true, "svg": true, "txt": true,
	"wasm": true, "xml": true,
}

// splitFolder cuts the folder of an app off a canonical path.
func splitFolder(path string) (folder, rest string) {
	rest = strings.TrimPrefix(path, "/")
	if first, inner, ok := strings.Cut(rest, "/"); ok && appFolders[first] {
		return first, inner
	}
	return "", rest
}

// secretNameOf returns the zero secretName for other files, and for files that are neither at the top of the site nor in the
// folder of an app.
func secretNameOf(path, host string) secretName {
	folder, rest := splitFolder(path)
	if folder == "config" && rest == "yaml" { // LiteLLM shows its settings there
		return secretName{kind: kindGateway, public: true}
	}
	switch first, inner, _ := strings.Cut(rest, "/"); {
	case inner == "":
	case first == ".git", first == ".svn", first == ".hg":
		return secretName{kind: first, folder: true}
	}
	if n, ok := secretNames[rest]; ok || strings.Contains(rest, "/") {
		return n
	}
	stem, ext, _ := strings.Cut(rest, ".")
	switch {
	case isNamedAfterSite(rest, host):
		return secretName{kind: kindBackup}
	case slices.ContainsFunc(segmentWords(rest), func(w string) bool { return exampleWords[w] }):
	case stem == "" && (ext == "env" || strings.HasPrefix(ext, "env") && strings.Contains("._-~", ext[3:4])):
		return secretName{kind: "environment"}
	case strings.Contains(rest, "config.php") && !strings.HasSuffix(rest, ".php"): // PHP does not show the original
		return secretName{kind: "php"}
	case isBackup(folder, rest):
		return secretName{kind: kindBackup}
	}
	return secretName{}
}

// isNamedAfterSite reports an archive such as www.example.com.zip on that site.
func isNamedAfterSite(name, host string) bool {
	rest, ok := strings.CutPrefix(strings.TrimPrefix(name, "www."), strings.TrimPrefix(host, "www.")+".")
	return ok && host != "" && archiveExtensions[rest[strings.LastIndexByte(rest, '.')+1:]]
}

// isBackup reports an archive or a database dump of a whole site.
func isBackup(folder, name string) bool {
	parts := strings.Split(name, ".")
	last := len(parts) - 1
	if last == 0 || !archiveExtensions[parts[last]] || slices.ContainsFunc(parts[1:], func(p string) bool { return pageExtensions[p] }) || hasVersion(parts) {
		return false
	}
	isSQL := slices.Contains(parts[1:], "sql")
	words := segmentWords(parts[0])
	for i, w := range words {
		words[i] = strings.TrimRight(w, "0123456789")
	}
	words = slices.DeleteFunc(words, func(w string) bool { return w == "" })
	switch {
	case isSQL:
		return !slices.ContainsFunc(words, func(w string) bool { return emptySQLWords[w] })
	case strings.HasPrefix(folder, "backup"):
		return true
	case len(words) == 0:
		return false
	}
	switch words[len(words)-1] {
	case "backup", "backups", "bak", "dump":
		return true
	}
	return !slices.ContainsFunc(words, func(w string) bool { return !backupNames[w] })
}

// hasVersion reports the name of a release, such as plugin-2.4.1.zip. A date such as 2026.04.01 is none.
func hasVersion(parts []string) bool {
	i := slices.IndexFunc(parts, isAllDigits)
	if i <= 0 {
		return false
	}
	before := parts[i-1]
	digits := len(before) - len(strings.TrimRight(before, "0123456789"))
	return digits > 0 && digits < 4
}
