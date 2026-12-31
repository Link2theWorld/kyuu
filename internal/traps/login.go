package traps

import (
	"context"
	"crypto/rand"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// LoginBait is a file with a login for another server, where no such account exists.
type LoginBait struct {
	Name    string // of the account
	File    string // without its directory
	Content string
	Changed time.Time // what the file says about its age
}

var (
	loginWords = []string{"restic", "backup", "borg", "sync", "mirror", "archive"}
	loginFiles = []string{"mirror", "copy", "push", "offsite", "nightly", "remote"}

	// loginLayouts are settings of copies to another server.
	loginLayouts = []string{
		`# Off-site copy, runs after the nightly dump
REMOTE_HOST="{host}"
REMOTE_PORT="{port}"
REMOTE_USER="{user}"
REMOTE_PASS="{pass}"
REMOTE_DIR="{dir}"
`,
		`# rsync over ssh to the second machine
SSH_HOST={host}
SSH_PORT={port}
SSH_USER={user}
SSHPASS={pass}
DEST={dir}
KEEP_DAYS=14
`,
		`# Weekly copy. A new password has to be set on both sides.
COPY_TO="{user}@[host]:{dir}"
COPY_PORT="{port}"
COPY_PASSWORD="{pass}"
COPY_EXCLUDE="cache tmp *.sock"
`,
		`# Repository on the other server
REPOSITORY="sftp://{user}@[host]:{port}/{dir}"
SFTP_PASSWORD="{pass}"
KEEP="--keep-daily 7 --keep-weekly 5"
`,
	}
	loginPlaces = []string{"/srv/backup", "/data/backup", "/var/backups/offsite", "/mnt/storage/copies"}
)

// LoginName makes up an account. Its shape is the one that scripts/kyuu-look.sh lists: other names that strangers try, or a
// password typed in the wrong place, stay on the server.
func LoginName() string {
	return loginWords[below(len(loginWords))] + "-" + strconv.Itoa(1_000_000+below(9_000_000))
}

// NewLoginBait makes up a login for the SSH server at host and port.
func NewLoginBait(host string, port int, now time.Time) LoginBait {
	b := LoginBait{Name: LoginName(), Changed: now.Add(-time.Duration(200*86400+below(700*86400)) * time.Second)}
	word, _, _ := strings.Cut(b.Name, "-")
	end := loginFiles[below(len(loginFiles))]
	for end == word {
		end = loginFiles[below(len(loginFiles))]
	}
	b.File = word + "-" + end
	// Without vowels no password spells what the file is.
	const letters = "bcdfghjkmnpqrstvwxyzBCDFGHJKLMNPQRSTVWXYZ23456789"
	pass := make([]byte, 20)
	for i := range pass {
		pass[i] = letters[below(len(letters))]
	}
	b.Content = strings.NewReplacer(
		"{host}", host, "[host]", strings.TrimSuffix(net.JoinHostPort(host, ""), ":"), // an IPv6 address gets brackets
		"{port}", strconv.Itoa(port), "{user}", b.Name, "{pass}", string(pass), "{dir}", loginPlaces[below(len(loginPlaces))],
	).Replace(loginLayouts[below(len(loginLayouts))])
	return b
}

// below returns a random number from 0 to n-1. The system's source of random numbers does not fail.
func below(n int) int {
	i, _ := rand.Int(rand.Reader, big.NewInt(int64(n)))
	return int(i.Int64())
}

// LoginUse is a login that somebody tried with the name in a decoy.
type LoginUse struct {
	Source string
	SeenOn string // the server that logged it
	// FromServer is the server that Source belongs to, or "".
	FromServer string
	At         time.Time
	// Logged is At by the clock of the server. It tells the use apart when KYUU reads the same line again.
	Logged time.Time
}

// LoginTried handles the use of a decoy that KYUU found in the login log of a server. The SSH server there wrote down where
// the connection came from, so the source counts as verified.
func (r *Receiver) LoginTried(ctx context.Context, trap core.IssuedTrap, use LoginUse) {
	now := r.now()
	if use.Logged.IsZero() {
		use.Logged = use.At
	}
	id := "ev_" + core.ComputeFingerprint(trap.ID, use.SeenOn+" "+use.Source, strconv.FormatInt(use.Logged.Unix(), 10))[:16]
	if r.cfg.Store != nil {
		known, _ := r.cfg.Store.ListTrapEvents(ctx, store.TrapEventFilter{TrapID: trap.ID})
		if i := slices.IndexFunc(known, func(ev core.TrapTriggerEvent) bool { return ev.ID == id }); i >= 0 {
			use.At = known[i].TriggeredAt
			if at, err := time.Parse(time.RFC3339Nano, known[i].Headers[core.LoginNoticedHeader]); err == nil {
				now = at // KYUU told about it before, and what a person decided since stands
			}
		}
	}
	ev := &core.TrapTriggerEvent{
		ID:             id,
		TokenID:        trap.TokenID,
		SourceIP:       use.Source,
		SourceVerified: true,
		ASN:            "Unknown",
		Country:        "Unknown",
		RoutePath:      "ssh:login",
		RequestSummary: "SSH login",
		TriggeredAt:    use.At,
	}
	r.routeEvent(ctx, &trap, ev, now, eventContext{login: &use})
}
