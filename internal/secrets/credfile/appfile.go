package credfile

import (
	"bytes"
	"crypto/sha1"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	// FactKindAppFile is emitted once per .env or Compose file of an application.
	FactKindAppFile = "secret.app_file"
	// AppSectionName is the section of kyuu-readonly-collect.sh that lists them.
	AppSectionName = "app_files"
)

// AppFileData is the data of the secret.app_file fact of a .env or Compose file.
func AppFileData(f FileRecord, collectedAt time.Time) map[string]any {
	data := fileData(f, collectedAt)
	data["opened"] = !f.Closed
	if f.Repo != "" {
		data["repo_path"], data["repo_differs"] = f.Repo, f.RepoDiffers
	}
	if f.EnvFile {
		data["env_file_used"] = true
	}
	if f.NoUserFound && f.Class == ClassDotenv {
		data["no_user_found"] = true
	}
	return data
}

// AppFileClass returns the class of a file of an application by its name, or "".
func AppFileClass(file string) string {
	base := strings.ToLower(path.Base(file))
	for _, part := range []string{"example", "sample", "template", ".dist", ".tmpl", ".tpl"} {
		if strings.Contains(base, part) {
			return ""
		}
	}
	yaml := strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")
	switch {
	case yaml && (strings.HasPrefix(base, "compose.") || strings.HasPrefix(base, "docker-compose")):
		return ClassComposeFile
	case base == ".env", base == ".env~", strings.HasPrefix(base, ".env."), strings.HasSuffix(base, ".env"):
		return ClassDotenv
	}
	return ""
}

// IsPasswordName reports whether a variable or option holds a password by its name.
func IsPasswordName(name string) bool {
	norm := normalizeName(name)
	for _, end := range []string{"password", "passwd", "pass", "pwd"} {
		if strings.HasSuffix(norm, end) {
			return true
		}
	}
	return false
}

// appSecretKind maps a value of a .env or Compose file to a secret kind. name is normalized.
func appSecretKind(name, valueKind string) string {
	switch {
	case IsPasswordName(name):
		return kindDatabasePassword
	case strings.Contains(name, "jwt"):
		return kindLongLivedJWTSecret
	case strings.Contains(name, "stripe") && valueKind == ValueSK:
		return kindStripeAPIKey
	case strings.Contains(name, "awssecret"):
		return kindAWSSecretKey
	case valueKind == ValueSK:
		return kindAIAPIKey
	}
	return kindLongLivedAPIToken
}

// AppFile describes a .env or Compose file that Go reads itself: file is its path on disk, display the one to report,
// and base the directory on disk that display is relative to ("" when it is the path on disk).
func AppFile(file, display, base string) (FileRecord, bool) {
	info, err := os.Stat(file)
	if err != nil {
		return FileRecord{}, false
	}
	rec := FileRecord{
		Path: display, Class: AppFileClass(display), Mode: NormalizeMode(octalPerm(info.Mode())),
		Size: info.Size(), MTimeUnix: info.ModTime().Unix(),
	}
	rec.UID, rec.GID = OwnerOf(info)
	if base != "" {
		rec.Parents = parentDirs(base, "", strings.TrimPrefix(display, "/"))
	}
	return rec, true
}

// Repository returns the directory of the git repository that tracks a file, or "", and whether it has another version of
// it. Below within, which can be "", it counts only when it has a copy elsewhere. The index is read here because git runs
// programs that the settings of a repository name.
func Repository(file, within string) (dir string, differs bool) {
	for dir = filepath.Dir(file); ; dir = filepath.Dir(dir) {
		if info, err := os.Stat(filepath.Join(dir, ".git")); err != nil || !info.IsDir() {
			if filepath.Dir(dir) == dir || dir == within {
				return "", false
			}
			continue
		}
		rel, err := filepath.Rel(dir, file)
		if err != nil {
			return "", false
		}
		settings, _ := os.ReadFile(filepath.Join(dir, ".git", "config"))
		index, err := os.ReadFile(filepath.Join(dir, ".git", "index"))
		if err != nil || within != "" && !bytes.Contains(settings, []byte("[remote ")) {
			return "", false
		}
		// Each entry ends with 20 bytes for the content, two with flags and the length of the path, the path, and a zero
		// byte. A file whose changes git has been told to overlook has two more bytes with flags.
		rel = filepath.ToSlash(rel) + "\x00"
		if at := bytes.Index(index, append([]byte{byte(len(rel) - 1)}, rel...)); at > 20 {
			content, err := os.ReadFile(file)
			id := sha1.Sum(append(fmt.Appendf(nil, "blob %d\x00", len(content)), content...))
			return dir, err != nil || !bytes.Equal(id[:], index[at-21:at-1])
		}
		if bytes.Contains(index, []byte("\x00"+rel)) {
			return dir, true
		}
		return "", false
	}
}
