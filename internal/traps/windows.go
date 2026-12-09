package traps

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Windows decoy defaults: the counterparts of /opt/app, /srv/app, and /srv/ops on POSIX hosts.
const (
	windowsDefaultAppDir    = `C:\ProgramData\App`
	windowsDefaultOpsDir    = `C:\ProgramData\Ops`
	windowsUsersDir         = `C:\Users`
	maxWindowsTargetPathLen = 240
)

// Windows ACL grants every decoy file keeps: LocalSystem and BUILTIN\Administrators.
const (
	windowsSystemSID         = "S-1-5-18"
	windowsAdministratorsSID = "S-1-5-32-544"
)

// windowsSIDRe matches a SID in string form, such as S-1-5-21-3623811015-3361044348-30300820-1003.
var windowsSIDRe = regexp.MustCompile(`^S-1-[0-9]{1,13}(-[0-9]{1,10}){1,14}$`)

var windowsReservedNames = func() map[string]bool {
	m := map[string]bool{"CON": true, "PRN": true, "AUX": true, "NUL": true}
	for i := 0; i <= 9; i++ {
		m[fmt.Sprintf("COM%d", i)] = true
		m[fmt.Sprintf("LPT%d", i)] = true
	}
	return m
}()

// normalizeTrapPlatform maps a TrapSpec or TrapCandidate platform to "" (POSIX) or core.PlatformWindows.
func normalizeTrapPlatform(raw string) (string, error) {
	p, err := core.NormalizePlatform(raw)
	if err != nil {
		return "", fmt.Errorf("traps: %w", err)
	}
	if p == core.PlatformWindows {
		return p, nil
	}
	return "", nil
}

// BundleScriptNames returns the deploy and rollback script names of a bundle or bundle host for platform.
func BundleScriptNames(platform string) (deploy, rollback string) {
	if platform == core.PlatformWindows {
		return "deploy.ps1", "rollback.ps1"
	}
	return "deploy.sh", "rollback.sh"
}

func isASCIILetter(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

func isWindowsPathChar(c byte) bool {
	switch {
	case isASCIILetter(c), c >= '0' && c <= '9':
		return true
	}
	switch c {
	case ' ', '_', '.', '(', ')', '-':
		return true
	}
	return false
}

// hasWindowsDrivePrefix reports whether p starts like an absolute Windows path: a drive letter, ':', and '\'.
func hasWindowsDrivePrefix(p string) bool {
	return len(p) >= 3 && isASCIILetter(p[0]) && p[1] == ':' && p[2] == '\\'
}

// validateWindowsTargetPath accepts an absolute drive path in canonical form: drive letter, ':', '\', then
// components separated by single backslashes. Components use [A-Za-z0-9 _.()-] (the characters the
// remediation templates accept in Windows paths), so UNC and device paths, alternate data streams,
// wildcards, quotes, control characters, and non-ASCII text are refused. "." and ".." components, empty
// components, trailing dots or spaces, device names (CON, NUL, COM1, ...), and the Windows directory are
// refused as well.
func validateWindowsTargetPath(p string) error {
	if !hasWindowsDrivePrefix(p) {
		return fmt.Errorf("traps: target path %q must be an absolute Windows path", p)
	}
	if len(p) > maxWindowsTargetPathLen {
		return fmt.Errorf("traps: target path %q is longer than %d characters", p, maxWindowsTargetPathLen)
	}
	comps := strings.Split(p[3:], `\`)
	for _, c := range comps {
		for i := 0; i < len(c); i++ {
			if !isWindowsPathChar(c[i]) {
				return fmt.Errorf("traps: target path %q may only use [A-Za-z0-9 _.()-] between backslashes", p)
			}
		}
		if c == "" || c == "." || c == ".." || strings.HasSuffix(c, ".") || strings.HasSuffix(c, " ") || strings.HasPrefix(c, " ") {
			return fmt.Errorf("traps: target path %q is not canonical", p)
		}
		base, _, _ := strings.Cut(c, ".")
		if windowsReservedNames[strings.ToUpper(strings.TrimRight(base, " "))] {
			return fmt.Errorf("traps: target path %q names a Windows device", p)
		}
	}
	if strings.EqualFold(comps[0], "Windows") {
		return fmt.Errorf("traps: refusing to target the Windows directory %q", p)
	}
	return nil
}

// validatePlatformTargetPath validates a decoy file path for a POSIX ("") or Windows host.
func validatePlatformTargetPath(platform, p string) error {
	if platform == core.PlatformWindows {
		return validateWindowsTargetPath(p)
	}
	return validateTargetFilePath(p)
}

// targetPathKey is the key under which a validated decoy path is deduplicated within one host:
// the cleaned path on POSIX, and the case-folded path on Windows, whose file names ignore case.
func targetPathKey(platform, p string) string {
	if platform == core.PlatformWindows {
		return strings.ToLower(p)
	}
	return path.Clean(p)
}

// targetDir returns the directory of a validated decoy path.
func targetDir(platform, p string) string {
	if platform == core.PlatformWindows {
		dir := p[:strings.LastIndexByte(p, '\\')]
		if len(dir) == 2 {
			return dir + `\`
		}
		return dir
	}
	return path.Dir(p)
}

// joinWindowsPath appends a file name to a Windows directory.
func joinWindowsPath(dir, name string) string {
	return strings.TrimRight(dir, `\`) + `\` + name
}

// windowsFilePath returns s with backslash separators when it is an absolute drive path ("C:/x" or "C:\x"),
// dropping a trailing ":<line>" suffix; otherwise "".
func windowsFilePath(s string) string {
	s = stripTrailingLineNumber(strings.TrimSpace(s))
	if len(s) < 3 || !isASCIILetter(s[0]) || s[1] != ':' || (s[2] != '\\' && s[2] != '/') {
		return ""
	}
	return strings.ReplaceAll(s, "/", `\`)
}

// BundleFileRelPath returns where a copy of the decoy at p goes under a bundle's files/ directory, with
// slash separators: a POSIX path without its leading slash, or a Windows path as its drive letter
// followed by its components (C:\Users\x\.env becomes C/Users/x/.env). Diff previews use the same path.
func BundleFileRelPath(p string) (string, error) {
	if hasWindowsDrivePrefix(p) {
		if err := validateWindowsTargetPath(p); err != nil {
			return "", err
		}
		return strings.ToUpper(p[:1]) + "/" + strings.ReplaceAll(p[3:], `\`, "/"), nil
	}
	rel := strings.TrimPrefix(path.Clean("/"+strings.TrimPrefix(p, "/")), "/")
	if !strings.HasPrefix(p, "/") || rel == "" || rel == "." {
		return "", fmt.Errorf("traps: unsafe decoy bundle path %q", p)
	}
	return rel, nil
}

// diffPathLabel is the path shown in a diff preview header for decoy path p.
func diffPathLabel(p string) string {
	if hasWindowsDrivePrefix(p) {
		if rel, err := BundleFileRelPath(p); err == nil {
			return rel
		}
	}
	return strings.TrimPrefix(p, "/")
}

func validateOwnerSID(sid string) error {
	if !windowsSIDRe.MatchString(sid) {
		return fmt.Errorf("traps: owner_sid %q is not a Windows SID", sid)
	}
	return nil
}

// windowsGrants lists the icacls grants of a decoy file: SYSTEM and Administrators with full control,
// and the owning account, when known, with read and write.
func windowsGrants(ownerSID string) []string {
	grants := []string{"*" + windowsSystemSID + ":(F)", "*" + windowsAdministratorsSID + ":(F)"}
	if ownerSID != "" && ownerSID != windowsSystemSID && ownerSID != windowsAdministratorsSID {
		grants = append(grants, "*"+ownerSID+":(R,W)")
	}
	return grants
}

// deployedContent is what a deploy script writes for f: its content, newline-terminated.
func deployedContent(f core.TrapBundleFile) string {
	if strings.HasSuffix(f.Content, "\n") {
		return f.Content
	}
	return f.Content + "\n"
}

// psQuote quotes s as a single-quoted PowerShell string. Callers pass ASCII only, so no typographic
// quote can close the string.
func psQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// psScriptLabel keeps the printable ASCII of a script header label.
func psScriptLabel(label string) string {
	var b strings.Builder
	for i := 0; i < len(label); i++ {
		if c := label[i]; c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		}
	}
	return b.String()
}

const psScriptPreamble = "$ErrorActionPreference = 'Stop'\nSet-StrictMode -Version 2.0\n"

const psSetDecoyFunc = `function Get-KyuuSha256([byte[]]$Bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return [System.BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '')
    } finally {
        $sha.Dispose()
    }
}

function Test-KyuuDecoy([string]$Path, [string]$Sha256) {
    if ([System.IO.Directory]::Exists($Path)) {
        return ('Decoy path is a directory: ' + $Path)
    }
    $backup = $Path + '.kyuu.bak'
    if ([System.IO.File]::Exists($Path) -and [System.IO.File]::Exists($backup)) {
        if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Sha256) {
            return ($Path + ' is not this decoy and ' + $backup + ' already exists')
        }
    }
}

function Set-KyuuDecoy([string]$Path, [string]$Sha256, [string[]]$Grant, [string]$Data) {
    $bytes = [System.Convert]::FromBase64String($Data)
    if ((Get-KyuuSha256 $bytes) -ne $Sha256) {
        throw ('Decoy content does not match its SHA-256: ' + $Path)
    }
    if ([System.IO.Directory]::Exists($Path)) {
        throw ('Decoy path is a directory: ' + $Path)
    }
    [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($Path))
    $backup = $Path + '.kyuu.bak'
    if ([System.IO.File]::Exists($Path)) {
        if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -eq $Sha256) {
            [System.IO.File]::Delete($Path)
        } elseif ([System.IO.File]::Exists($backup)) {
            throw ($Path + ' is not this decoy and ' + $backup + ' already exists')
        } else {
            [System.IO.File]::Move($Path, $backup)
        }
    }
    [System.IO.File]::WriteAllBytes($Path, $bytes)
    icacls $Path /inheritance:r /grant:r $Grant | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw ('icacls failed: ' + $Path)
    }
}
`

const psRestoreDecoyFunc = `function Restore-KyuuDecoy([string]$Path, [string]$Sha256) {
    $backup = $Path + '.kyuu.bak'
    if ([System.IO.File]::Exists($backup)) {
        if ([System.IO.File]::Exists($Path)) {
            [System.IO.File]::Delete($Path)
        }
        [System.IO.File]::Move($backup, $Path)
    } elseif ([System.IO.File]::Exists($Path)) {
        if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -eq $Sha256) {
            [System.IO.File]::Delete($Path)
        }
    }
}
`

// psBase64LineLen is the width of the base64 lines a deploy.ps1 embeds decoy content in.
const psBase64LineLen = 76

// buildPowerShellDeployScript renders deploy.ps1 for a Windows host (Windows PowerShell 5.1 or later).
// Decoy content is embedded as base64 checked against its SHA-256, so no content can change the
// script; the plaintext is in the bundle's files/ and diff.patch. Every decoy path is checked before
// anything is changed. A file already at a decoy path that is not the same decoy is renamed to
// <path>.kyuu.bak; when that backup already exists the script stops instead. Every decoy loses
// inherited ACEs and keeps SYSTEM, Administrators, and the owning account when known.
func buildPowerShellDeployScript(label string, files []core.TrapBundleFile) (string, error) {
	var b strings.Builder
	b.WriteString("#Requires -Version 5.1\n")
	fmt.Fprintf(&b, "# KYUU passive decoy deployment script (%s)\n", psScriptLabel(label))
	b.WriteString("# Review diff preview before running on target host. Zero active probing or network calls.\n")
	b.WriteString(psScriptPreamble)
	b.WriteString("\n")
	b.WriteString(psSetDecoyFunc)

	b.WriteString("\n$conflicts = @(\n")
	for _, f := range files {
		if err := validateWindowsTargetPath(f.Path); err != nil {
			return "", err
		}
		sum := sha256.Sum256([]byte(deployedContent(f)))
		fmt.Fprintf(&b, "    Test-KyuuDecoy -Path %s -Sha256 '%s'\n", psQuote(f.Path), hex.EncodeToString(sum[:]))
	}
	b.WriteString(")\n")
	b.WriteString("if ($conflicts.Count -gt 0) {\n")
	b.WriteString("    throw (($conflicts -join '; ') + '; nothing was changed')\n")
	b.WriteString("}\n")

	for _, f := range files {
		if f.OwnerSID != "" {
			if err := validateOwnerSID(f.OwnerSID); err != nil {
				return "", err
			}
		}
		rel, err := BundleFileRelPath(f.Path)
		if err != nil {
			return "", err
		}
		content := deployedContent(f)
		sum := sha256.Sum256([]byte(content))
		encoded := base64.StdEncoding.EncodeToString([]byte(content))

		grants := windowsGrants(f.OwnerSID)
		quotedGrants := make([]string, len(grants))
		for i, g := range grants {
			quotedGrants[i] = psQuote(g)
		}

		fmt.Fprintf(&b, "\n# files/%s\n", rel)
		b.WriteString("$data = @(\n")
		for len(encoded) > 0 {
			n := min(psBase64LineLen, len(encoded))
			fmt.Fprintf(&b, "    '%s'\n", encoded[:n])
			encoded = encoded[n:]
		}
		b.WriteString(") -join ''\n")
		fmt.Fprintf(&b, "Set-KyuuDecoy -Path %s -Sha256 '%s' -Grant @(%s) -Data $data\n",
			psQuote(f.Path), hex.EncodeToString(sum[:]), strings.Join(quotedGrants, ", "))
	}
	return checkPowerShellScript(b.String())
}

// buildPowerShellRollbackScript renders rollback.ps1: in reverse order, each decoy is replaced by its
// .kyuu.bak backup when there is one, or removed when the file is still the planned decoy.
func buildPowerShellRollbackScript(label string, files []core.TrapBundleFile) (string, error) {
	var b strings.Builder
	b.WriteString("#Requires -Version 5.1\n")
	fmt.Fprintf(&b, "# KYUU passive decoy rollback script (%s)\n", psScriptLabel(label))
	b.WriteString(psScriptPreamble)
	b.WriteString("\n")
	b.WriteString(psRestoreDecoyFunc)
	b.WriteString("\n")
	for i := len(files) - 1; i >= 0; i-- {
		f := files[i]
		if err := validateWindowsTargetPath(f.Path); err != nil {
			return "", err
		}
		sum := sha256.Sum256([]byte(deployedContent(f)))
		fmt.Fprintf(&b, "Restore-KyuuDecoy -Path %s -Sha256 '%s'\n", psQuote(f.Path), hex.EncodeToString(sum[:]))
	}
	return checkPowerShellScript(b.String())
}

// checkPowerShellScript requires printable ASCII plus newlines, so Windows PowerShell 5.1 reads the
// script the same way with or without a byte order mark.
func checkPowerShellScript(s string) (string, error) {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != '\n' && (c < 0x20 || c >= 0x7f) {
			return "", errors.New("traps: PowerShell script would hold a non-ASCII or control character")
		}
	}
	return s, nil
}
