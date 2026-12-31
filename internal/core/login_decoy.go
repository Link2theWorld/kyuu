package core

import "time"

// The states of a LoginDecoy.
const (
	LoginDecoyWaiting = "waiting" // the command that places it did not say yet that it did
	LoginDecoyPlaced  = "placed"
	LoginDecoyRetired = "retired" // taken away or replaced. Whoever read it before can still use it.
)

// Headers of the event of a LoginDecoy that somebody used. KYUU sets them itself, like InferenceEventHeader.
const (
	LoginSeenOnHeader     = "kyuu.seen_on"     // the server where the login was tried
	LoginFromServerHeader = "kyuu.from_server" // the server that the login came from, when the owner has it
	LoginNoticedHeader    = "kyuu.noticed_at"  // when KYUU read of it, which is minutes to days after the login
)

// LoginDecoy is a file on Server with a login for PointsTo. The account never existed, so whoever names it there read the
// file. KYUU keeps neither the name nor the password.
type LoginDecoy struct {
	TrapID     string // of the IssuedTrap
	Server     string // the ID of a target, like PointsTo
	PointsTo   string
	NameSum    string // SHA-256 of the name of the account, in hex
	File       string
	ContentSum string // SHA-256 of the file, in hex
	State      string
	MadeAt     time.Time
	PlacedAt   time.Time
	RetiredAt  time.Time
}

// LoginWatch is how KYUU reads the SSH logins of a server, and how the person last logged in there.
type LoginWatch struct {
	Server string
	// Login and KeyFile are the way in of the person: an account and the path of a private key, or "" for a password.
	Login   string
	KeyFile string
	// Watched means that the server has the script that reads its logins.
	Watched   bool
	ReadUntil time.Time // by the clock of the server
	ReadAt    time.Time // when the last reading succeeded
	CutAt     time.Time // when a reading last came without a part of the log
	TestedAt  time.Time // when KYUU last tried a login there to see whether it notices
	Error     string    // why the last reading failed, or ""
}
