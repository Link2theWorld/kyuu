package collectors

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

// buildCredentialFiles turns the win_credential_files section into secret.credential_file
// facts (same kind and fields as Linux hosts). Section format, fields "|"-separated:
//
//	scan|<root|user|fixture>
//	file|<path>|<class>|<profile user>|<profile user SID>|<size>|<mtime>
//	trunc|<path>
//	entry|<path>|<line>|<status>|<value kind>|<key name>|<fingerprint>
//	acl|<path>|<owner SID>|<A|D,SID,mask;...>
//	end|<path>
//
// Paths use forward slashes ("C:/Users/alice/.aws/credentials"). The Unix mode is derived
// from the DACL: owner digit = the profile user, group digit = 0, other digit = any local
// user (Everyone, Authenticated Users, Users, ...). Without a DACL the mode is unknown.
func (b *winFactBuilder) buildCredentialFiles() []core.Fact {
	sec := b.snap.section(WinSectionCredentials)
	if sec == nil {
		return nil
	}
	var (
		files    []credfile.FileRecord
		userSIDs []string
		fileACLs []*winACL
		scanMode string
		cur      = -1
	)
	for _, r := range sec.records {
		switch r.tag {
		case "scan":
			scanMode = cleanToken(r.f(0), 16)
		case "file":
			cur = -1
			p := r.f(0)
			if !validWindowsCredPath(p) || !credfile.IsKnownClass(r.f(1)) || len(files) >= credfile.MaxFiles {
				continue
			}
			size, _ := strconv.ParseInt(strings.TrimSpace(r.f(4)), 10, 64)
			mtime, _ := strconv.ParseInt(strings.TrimSpace(r.f(5)), 10, 64)
			files = append(files, credfile.FileRecord{
				Path:      p,
				Class:     r.f(1),
				HomeUser:  cleanCredUser(r.f(2)),
				UID:       -1,
				GID:       -1,
				Size:      max(size, 0),
				MTimeUnix: max(mtime, 0),
			})
			userSIDs = append(userSIDs, normalizeSID(r.f(3)))
			fileACLs = append(fileACLs, nil)
			cur = len(files) - 1
		case "trunc":
			if cur >= 0 && r.f(0) == files[cur].Path {
				files[cur].Truncated = true
			}
		case "entry":
			if cur < 0 || r.f(0) != files[cur].Path || len(files[cur].Entries) >= credfile.MaxEntriesPerFile || len(r.fields) < 6 {
				continue
			}
			if e, ok := credfile.ParseEntry(r.fields[1:]); ok {
				files[cur].Entries = append(files[cur].Entries, e)
			}
		case "acl":
			if cur >= 0 && r.f(0) == files[cur].Path && fileACLs[cur] == nil {
				fileACLs[cur] = &winACL{path: r.f(0), kind: "file", state: "ok", owner: normalizeSID(r.f(1)), aces: parseWinACEs(r.f(2))}
			}
		case "end":
			cur = -1
		}
	}
	if len(files) == 0 {
		return nil
	}
	type extra struct {
		ownerSID string
		readers  []string
		aclKnown bool
		userSID  string
	}
	extras := make(map[string]extra, len(files))
	for i := range files {
		userSID := userSIDs[i]
		if userSID == "" {
			if u := b.userByName[strings.ToLower(files[i].HomeUser)]; u != nil {
				userSID = u.sid
			}
		}
		files[i].UID = localRID(userSID, b.machineSID)
		if userSID == sidLocalSystem {
			files[i].UID = 0
		}
		ex := extra{userSID: userSID}
		if acl := fileACLs[i]; acl != nil && len(acl.aces) > 0 {
			var owner uint32
			if userSID != "" {
				var groups []string
				if u := b.userBySID[userSID]; u != nil {
					groups = u.groupSID
				}
				owner = acl.permDigit(winUserSet(userSID, groups))
			}
			other := acl.permDigit(winGenericUserSet())
			files[i].Mode = fmt.Sprintf("%04o", owner<<6|other)
			ex.aclKnown = true
			ex.ownerSID = acl.owner
			for _, sid := range acl.aceSIDs() {
				if acl.grantedBits(map[string]bool{sid: true}, winFileReadData) != 0 && len(ex.readers) < 16 {
					ex.readers = append(ex.readers, b.sidName(sid))
				}
			}
		}
		if _, dup := extras[files[i].Path]; !dup {
			extras[files[i].Path] = ex
		}
	}
	facts := credfile.BuildFacts(b.cid, b.targetID, scanMode, files, b.collectedAt)
	for i := range facts {
		ex := extras[facts[i].Key]
		readers := ex.readers
		if readers == nil {
			readers = []string{}
		}
		add := core.SanitizeEvidence(map[string]any{
			"platform":      core.PlatformWindows,
			"acl_checked":   ex.aclKnown,
			"owner_sid":     ex.ownerSID,
			"home_user_sid": ex.userSID,
			"readers":       readers,
		})
		for k, v := range add {
			facts[i].Data[k] = v
		}
		facts[i].ContentHash = core.ComputeContentHash(facts[i].Kind, facts[i].Key, facts[i].Data)
	}
	return facts
}

// validWindowsCredPath accepts "<drive>:/..." paths of at most 1024 bytes without control,
// format or "|" characters.
func validWindowsCredPath(p string) bool {
	if len(p) < 4 || len(p) > 1024 || !utf8.ValidString(p) {
		return false
	}
	c := p[0]
	if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') || p[1] != ':' || p[2] != '/' {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f || r == '|' || r == '\\' || (r >= 0x80 && r <= 0x9f) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return false
		}
	}
	return !strings.Contains(p, "/../") && !strings.HasSuffix(p, "/..")
}

// cleanCredUser accepts a profile user name (Unicode allowed) of at most 64 bytes.
func cleanCredUser(u string) string {
	u = strings.TrimSpace(u)
	if u == "" || u == "-" || len(u) > 64 || !utf8.ValidString(u) {
		return ""
	}
	for _, r := range u {
		if r < 0x20 || r == 0x7f || r == '|' || (r >= 0x80 && r <= 0x9f) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return ""
		}
	}
	return u
}
