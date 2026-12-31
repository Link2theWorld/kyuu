package dashboard

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// UpkeepDesk keeps KYUU itself in order from the Web Console: what it may ask other computers for, who hears when it goes
// quiet, and its backups.
type UpkeepDesk interface {
	UpkeepState() HomeUpkeep
	// Choose keeps what the person decided about these questions. A nil field stays as it is.
	Choose(ctx context.Context, choice UpkeepChoice) error
	// CompareNow asks for the known holes in what the servers run, once more and before the day is over.
	CompareNow() error
	CheckReleaseNow(ctx context.Context) error
	// SetPing tries the address of a monitoring service and keeps it. An empty address ends that.
	SetPing(ctx context.Context, req PingRequest) error
	// SetNotify sends a test message to a notification channel and keeps the channel when that arrived. Without a kind it
	// ends the messages, and the page asks no more.
	SetNotify(ctx context.Context, req NotifyRequest) error
	ChooseNotify(only core.NotifyOnly) error
	// Backup writes an encrypted file, which UpkeepState then names.
	Backup(ctx context.Context, req BackupRequest) error
	// BackupFile returns the path of a file that Backup wrote a moment ago, and the name for the person.
	BackupFile(id string) (path, name string, ok bool)
	// BackupTaken notes that the person has the file: until then there is no backup.
	BackupTaken(id string)
	// OpenBackup reads and checks a file of the person. Nothing changes yet.
	OpenBackup(ctx context.Context, password string, file io.Reader) error
	// Restore replaces the data of this KYUU with what OpenBackup read, and KYUU starts again.
	Restore(ctx context.Context, passphrase, actor string) error
	DropOpened()
	// Space adds up what this KYUU takes on the disk.
	Space(ctx context.Context) (SpaceUse, error)
	// Clean deletes what SpaceUse.Clean lists and nothing else, or the data from before the restore of that name.
	Clean(ctx context.Context, before string) (Cleaned, error)
	// WouldForget counts what Retain would delete, and changes nothing.
	WouldForget(ctx context.Context, days int) (OldRecords, error)
	// Retain keeps records for this many days. The older ones go now when sure is true, and it fails without that when
	// the time gets shorter.
	Retain(ctx context.Context, days int, sure bool) (OldRecords, error)
	// SetDigest decides about the daily summary. Nothing goes out for a time that is over.
	SetDigest(ctx context.Context, req DigestRequest) error
	// Digests returns the summaries of the last days, and what one would say now.
	Digests(ctx context.Context) (DigestView, error)
	// TryDigest has the AI write once about what is new now, for Digests.
	TryDigest(ctx context.Context) error
}

// UpkeepChoice is what the person allows KYUU to ask, and how often.
type UpkeepChoice struct {
	Releases *bool `json:"releases"` // GitHub, for a newer version
	Compare  *bool `json:"compare"`  // osv.dev, which gets the names and versions of what the servers run
	// Minutes from one comparison to the next, of the programs that strangers reach and of all programs.
	ExposedEvery *int  `json:"exposed_every"`
	CompareEvery *int  `json:"compare_every"`
	Unfixed      *bool `json:"unfixed"` // also report the worst holes that have no update yet
}

// NotifyRequest names a notification channel. Secret is what lets somebody send there: the address of a webhook or an ntfy
// topic, the token of a Telegram bot, or the password of a mailbox.
type NotifyRequest struct {
	Kind       string `json:"kind"`
	Secret     string `json:"secret"`
	To         string `json:"to"`         // the chat, or the e-mail address
	Server     string `json:"server"`     // of the mailbox, when KYUU cannot find it
	Lang       string `json:"lang"`       // of the page
	Passphrase string `json:"passphrase"` // see HomeUpkeep.Passphrase
}

// PingRequest names the address of a monitoring service, which is a secret.
type PingRequest struct {
	URL        string `json:"url"`
	Passphrase string `json:"passphrase"` // see HomeUpkeep.Passphrase
}

// BackupRequest has the password for a new backup.
type BackupRequest struct {
	Password   string `json:"password"`
	Passphrase string `json:"passphrase"` // see HomeUpkeep.Passphrase
}

// HomeUpkeep is what the page says about KYUU itself. Times are RFC 3339 or empty.
type HomeUpkeep struct {
	Here       bool   `json:"here"` // the page is open on the computer of KYUU, and may change what follows
	Version    string `json:"version"`
	Passphrase string `json:"passphrase"` // what a form asks for: "new" for a new vault, "old" for a locked one, or ""

	Releases  *bool        `json:"releases"` // null: nobody has chosen yet
	Release   *HomeRelease `json:"release"`  // a newer version
	CheckedAt string       `json:"checked_at"`

	Compare       *bool  `json:"compare"` // null: nobody has chosen yet
	Comparing     bool   `json:"comparing"`
	ComparedAt    string `json:"compared_at"`
	CompareFailed bool   `json:"compare_failed"`
	CompareEvery  int    `json:"compare_every"` // minutes
	ExposedAt     string `json:"exposed_at"`    // the last time for the programs that strangers reach
	ExposedEvery  int    `json:"exposed_every"` // minutes
	Unfixed       bool   `json:"unfixed"`       // the worst holes without an update are reported as well

	Ping       bool   `json:"ping"` // a monitoring service hears from KYUU
	PingAt     string `json:"ping_at"`
	PingFailed bool   `json:"ping_failed"`

	Notify HomeNotify `json:"notify"`

	Pause *HomePause `json:"pause"` // the last time that KYUU did not run

	BackupAt string        `json:"backup_at"` // when the last backup that the person took was made
	Backup   *HomeBackup   `json:"backup"`    // it is ready for the person
	Opened   *OpenedBackup `json:"opened"`    // it waits for the person to agree
	Restored *HomeRestored `json:"restored"`

	RetentionDays int  `json:"retention_days"`
	DiskLow       bool `json:"disk_low"`

	Digest HomeDigest `json:"digest"`
}

// HomeNotify is where the messages of KYUU go. The page never gets the secret of a channel.
type HomeNotify struct {
	Ask    bool     `json:"ask"`    // nobody has chosen yet
	Kind   string   `json:"kind"`   // of the channel that was set on the page, or ""
	Others []string `json:"others"` // the kinds of the channels in kyuu.yaml, which get everything
	core.NotifyOnly
	Minimal bool   `json:"minimal"` // the messages name no server and no address
	At      string `json:"at"`      // of the last message
	Failed  bool   `json:"failed"`  // it did not arrive
}

// HomeRelease is a published version that is newer than this one.
type HomeRelease struct {
	Version  string `json:"version"`
	URL      string `json:"url"`
	Security bool   `json:"security"`
	At       string `json:"at"`
}

// HomePause is a time in which nobody watched the servers. Why is stopped, crashed or slept.
type HomePause struct {
	From string `json:"from"`
	To   string `json:"to"`
	Why  string `json:"why"`
}

// HomeBackup is a backup that was just made.
type HomeBackup struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	Until string `json:"until"` // then it is deleted here
	Taken bool   `json:"taken"` // the person has it
}

// OpenedBackup is a backup that would replace the data of this KYUU.
type OpenedBackup struct {
	Made    string `json:"made"`
	Version string `json:"version"`
	Servers int    `json:"servers"`
	Secrets bool   `json:"secrets"` // a vault has to keep them, see HomeUpkeep.Passphrase
}

// HomeRestored is the end of the last restore.
type HomeRestored struct {
	At   string `json:"at"`
	Made string `json:"made"`
	Kept string `json:"kept"` // the folder with the data from before; empty when the restore failed
	// The working mode of before, when the backup has a stronger one, and that KYUU still asks before it blocks.
	Mode      string `json:"mode,omitempty"`
	AsksFirst bool   `json:"asks_first,omitempty"`
}

const maxBackupUpload = 8 << 30

// handleAPIUpkeep serves GET /api/v1/upkeep/backup/<id>, GET /api/v1/upkeep/space, GET /api/v1/upkeep/digests and
// POST /api/v1/upkeep/<what>.
func (s *Server) handleAPIUpkeep(w http.ResponseWriter, r *http.Request) {
	what := strings.TrimPrefix(r.URL.Path, "/api/v1/upkeep/")
	desk := s.cfg.Upkeep
	allowed := desk != nil && s.chatEnabled() && OnThisComputer(r)
	id, isBackup := strings.CutPrefix(what, "backup/")
	if (isBackup || what == "space" || what == "digests") && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		switch {
		case !allowed:
			s.writeJSONError(w, http.StatusNotFound, "Not found")
		case isBackup:
			s.sendBackup(w, r, id)
		case what == "digests":
			s.writeDigests(w, r)
		default:
			s.writeSpace(w, r)
		}
		return
	}
	if !s.allowMutation(w, r) {
		return
	}
	if !allowed {
		s.writeJSONError(w, http.StatusForbidden, "This is set on the computer that runs KYUU")
		return
	}
	actor := requestAuditActor(r)
	// note writes down who asked for what, before anything happens.
	note := func(detail map[string]string) error {
		if err := s.recordConsoleLedger("dashboard.upkeep."+strings.ReplaceAll(what, "/", "."), "kyuu", actor, detail); err != nil {
			return errLedgerWrite
		}
		return nil
	}
	var err error
	switch what {
	case "choose":
		var req UpkeepChoice
		if err = decodeOptionalJSONBody(w, r, &req); err == nil {
			if err = note(map[string]string{"releases": choiceText(req.Releases), "compare": choiceText(req.Compare), "exposed_every": minutesText(req.ExposedEvery), "compare_every": minutesText(req.CompareEvery), "unfixed": choiceText(req.Unfixed)}); err == nil {
				err = desk.Choose(r.Context(), req)
			}
		}
	case "compare":
		if err = note(nil); err == nil {
			err = desk.CompareNow()
		}
	case "release":
		if err = note(nil); err == nil {
			err = desk.CheckReleaseNow(r.Context())
		}
	case "ping":
		var req PingRequest
		if err = decodeOptionalJSONBody(w, r, &req); err == nil {
			if err = note(map[string]string{"on": choiceText(new(strings.TrimSpace(req.URL) != ""))}); err == nil {
				err = desk.SetPing(r.Context(), req)
			}
		}
	case "notify":
		var req NotifyRequest
		if err = decodeOptionalJSONBody(w, r, &req); err == nil {
			if err = note(map[string]string{"on": choiceText(new(req.Kind != "")), "kind": core.SanitizeUntrustedText(req.Kind, 16)}); err == nil {
				err = desk.SetNotify(r.Context(), req)
			}
		}
	case "notify/kinds":
		var req core.NotifyOnly
		if err = decodeOptionalJSONBody(w, r, &req); err == nil {
			if err = note(map[string]string{"intrusions": choiceText(&req.Intrusions), "urgent": choiceText(&req.Urgent), "approvals": choiceText(&req.Approvals)}); err == nil {
				err = desk.ChooseNotify(req)
			}
		}
	case "digest":
		var req DigestRequest
		if err = decodeOptionalJSONBody(w, r, &req); err == nil {
			if err = note(map[string]string{"morning": hourText(req.Morning), "evening": hourText(req.Evening), "send": choiceText(&req.Send), "ai": choiceText(&req.AI)}); err == nil {
				err = desk.SetDigest(r.Context(), req)
			}
		}
	case "digest/try":
		if err = note(nil); err == nil {
			err = desk.TryDigest(r.Context())
		}
	case "backup":
		var req BackupRequest
		if err = decodeOptionalJSONBody(w, r, &req); err == nil {
			if err = note(nil); err == nil {
				err = desk.Backup(r.Context(), req)
			}
		}
	case "taken":
		var req struct {
			ID string `json:"id"`
		}
		if err = decodeOptionalJSONBody(w, r, &req); err == nil {
			desk.BackupTaken(req.ID)
		}
	case "open":
		if err = note(nil); err == nil {
			err = openUploadedBackup(w, r, desk)
		}
	case "restore":
		var req struct {
			Passphrase string `json:"passphrase"`
		}
		if err = decodeOptionalJSONBody(w, r, &req); err == nil {
			if err = note(nil); err == nil {
				err = desk.Restore(r.Context(), req.Passphrase, actor)
			}
		}
	case "drop":
		desk.DropOpened()
	case "clean", "retention": // these answer more than home
		if what == "clean" {
			err = s.cleanUp(w, r, actor)
		} else {
			err = s.retain(w, r, actor)
		}
		if err != nil {
			s.writeCodedError(w, http.StatusBadRequest, err)
		}
		return
	default:
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	if err != nil {
		s.writeCodedError(w, http.StatusBadRequest, err)
		return
	}
	s.writeHome(w, r, http.StatusOK)
}

var errLedgerWrite = errors.New("dashboard: audit ledger write failed")

func minutesText(n *int) string {
	if n == nil {
		return "unchanged"
	}
	return strconv.Itoa(*n)
}

func hourText(h *int) string {
	if h == nil {
		return "off"
	}
	return strconv.Itoa(*h) + ":00"
}

func choiceText(b *bool) string {
	switch {
	case b == nil:
		return "unchanged"
	case *b:
		return "on"
	default:
		return "off"
	}
}

// openUploadedBackup reads a form of two parts, the password and then the file, without keeping the file.
func openUploadedBackup(w http.ResponseWriter, r *http.Request, desk UpkeepDesk) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBackupUpload)
	form, err := r.MultipartReader()
	if err != nil {
		return err
	}
	part, err := form.NextPart()
	if err != nil || part.FormName() != "password" {
		return errors.New("dashboard: the password comes first")
	}
	password, err := io.ReadAll(io.LimitReader(part, 4<<10))
	if err != nil {
		return err
	}
	if part, err = form.NextPart(); err != nil || part.FormName() != "file" {
		return errors.New("dashboard: no file")
	}
	return desk.OpenBackup(r.Context(), strings.TrimSpace(string(password)), part)
}

func (s *Server) sendBackup(w http.ResponseWriter, r *http.Request, id string) {
	path, name, ok := s.cfg.Upkeep.BackupFile(id)
	if !ok {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, "The backup cannot be read")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	if r.Method == http.MethodHead {
		return
	}
	// The window of the Mac app asks where to put the file, and says later that it is there.
	if n, err := io.Copy(w, f); err == nil && n == info.Size() && !r.URL.Query().Has("asks") {
		s.cfg.Upkeep.BackupTaken(id)
	}
}
