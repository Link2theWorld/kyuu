package core

import (
	"net/netip"
	"time"
)

// How KYUU recognised an address of the owner.
const (
	OwnerByKey     = "key"     // an SSH login with a key
	OwnerByConsole = "console" // somebody uses the web console from there
	OwnerByHand    = "hand"    // a person added it
	OwnerServer    = "server"  // one of their servers has it, as the last audit saw

	// These two count only while the login is open: an attacker can have guessed the password.
	OwnerByPass  = "password" // an SSH login with a password
	OwnerByLogin = "login"    // an SSH login, nobody knows how it was made

	// SeenVisitors is not an address of the owner: ordinary visitors of a website come from it, many as a rule. It is that
	// of a proxy in front of the server, an office or a mobile network.
	SeenVisitors = "visitors"
)

// Owner is an address from which the people who run the servers work, or many visitors of a website. A person decides
// before it is blocked.
type Owner struct {
	// Address is an IPv4 address, the /64 network of an IPv6 address, or what a person entered.
	Address string `json:"address"`
	How     string `json:"how"`
	// Account and Server are those of the SSH login.
	Account   string    `json:"account,omitempty"`
	Server    string    `json:"server,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	// Removed means that a person said the address is not theirs. It does not become one of the owner again by itself.
	Removed bool `json:"removed,omitempty"`
}

// OwnerAddress returns how the address of somebody who works on the servers is listed. It reports false for one that
// says nothing about where they are, like loopback.
func OwnerAddress(addr netip.Addr) (string, bool) {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.Zone() != "" {
		return "", false
	}
	return ClientKey(addr.String()), true
}

// Guess reports whether a password is all that speaks for the owner. An attacker can have guessed it.
func (o Owner) Guess() bool { return o.How == OwnerByPass || o.How == OwnerByLogin }

// Whose says whose address it is and how it was recognised.
func (o Owner) Whose() string {
	switch {
	case o.How == SeenVisitors:
		return o.Sign()
	case o.Guess():
		return "perhaps an address of the owner, " + o.Sign()
	}
	return "an address of the owner, " + o.Sign()
}

// Sign says how the address was recognised, and when.
func (o Owner) Sign() string {
	where := ""
	if o.Server != "" {
		where += " on " + o.Server
	}
	if o.Account != "" {
		where += " as " + o.Account
	}
	switch o.How {
	case OwnerByKey:
		return "SSH login with a key" + where + ", last " + ClockTime(o.LastSeen)
	case OwnerByConsole:
		return "the KYUU console was used from there, last " + ClockTime(o.LastSeen)
	case OwnerByPass:
		return "SSH login with a password" + where + ", open since " + ClockTime(o.FirstSeen)
	case OwnerByLogin:
		return "open SSH login" + where
	case OwnerServer:
		return "the server " + o.Server + " has it"
	case SeenVisitors:
		return "visitors of a website" + where + " come from it, last " + ClockTime(o.LastSeen)
	}
	return "added by hand"
}

// ClockTime writes a time for a person, by the clock of the computer that runs KYUU.
func ClockTime(t time.Time) string { return t.Local().Format("2006-01-02 15:04 MST") }
