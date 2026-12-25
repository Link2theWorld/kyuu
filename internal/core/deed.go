package core

import (
	"slices"
	"strings"
	"time"
)

// Deed is what a source did, in words that everybody knows.
type Deed string

const (
	DeedGotIn        Deed = "got_in"
	DeedSecretsTaken Deed = "secrets_taken"
	DeedDecoy        Deed = "decoy"
	DeedExploit      Deed = "exploit"
	DeedTurns        Deed = "turns"
	DeedPasswords    Deed = "passwords"
	DeedSecrets      Deed = "secrets"
	DeedProbes       Deed = "probes"
)

// Deeds lists them, the worst first.
func Deeds() []Deed {
	return []Deed{DeedGotIn, DeedSecretsTaken, DeedDecoy, DeedExploit, DeedTurns, DeedPasswords, DeedSecrets, DeedProbes}
}

// Worse reports whether d says more against a source than other does.
func (d Deed) Worse(other Deed) bool {
	i, j := slices.Index(Deeds(), d), slices.Index(Deeds(), other)
	return i >= 0 && (j < 0 || i < j)
}

// Worked reports whether the source got what it was after. Blocking it does not undo that.
func (d Deed) Worked() bool { return d == DeedGotIn || d == DeedSecretsTaken }

// Began returns what a source did before d, if there is no other way to it.
func (d Deed) Began() Deed {
	switch d {
	case DeedGotIn:
		return DeedPasswords
	case DeedSecretsTaken:
		return DeedSecrets
	}
	return ""
}

// String says it of one source and of several alike.
func (d Deed) String() string {
	switch d {
	case DeedGotIn:
		return "attacked, then signed in"
	case DeedSecretsTaken:
		return "took files with passwords"
	case DeedDecoy:
		return "used a decoy"
	case DeedExploit:
		return "sent attack code"
	case DeedTurns:
		return "took turns with many other addresses"
	case DeedPasswords:
		return "tried many passwords"
	case DeedSecrets:
		return "looked for files with passwords"
	case DeedProbes:
		return "looked for weak spots"
	}
	return ""
}

const attackPrefix = "atk_"

// AttackID names an attack: what sources do alike on one server.
func AttackID(server string, deed Deed) string {
	if deed == "" {
		return ""
	}
	return attackPrefix + ComputeFingerprint("attack", strings.ToLower(server), string(deed))[:12]
}

// IsAttackID tells the ID of an attack from the one of an action.
func IsAttackID(id string) bool { return strings.HasPrefix(id, attackPrefix) }

// AttackStatePrefix begins the keys under which the enforcement state holds the answers.
const AttackStatePrefix = "attack:"

// AttackAnswer is what a person said about all of an attack.
type AttackAnswer struct {
	ID     string `json:"id"`
	Server string `json:"server"`
	Deed   Deed   `json:"deed"`
	// Block lets KYUU block further sources of the attack by itself. Otherwise it goes on listing them, and tells nobody.
	Block   bool      `json:"block"`
	Actor   string    `json:"actor"`
	Channel string    `json:"channel"`
	At      time.Time `json:"at"`
	Until   time.Time `json:"until"`
}
